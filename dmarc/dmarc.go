package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/hyz-is/arandu-mail/mime"
)

// Errors returned by Parse and ParseMessage. They are wrapped with the detail,
// so compare them with errors.Is.
var (
	// ErrNotReport reports an input that holds no aggregate report.
	ErrNotReport = errors.New("dmarc: no aggregate report found")
	// ErrInvalid reports a document that is malformed or breaks the schema in a
	// way that leaves no usable report.
	ErrInvalid = errors.New("dmarc: invalid report")
	// ErrDTD reports a document type declaration, which is never read.
	ErrDTD = errors.New("dmarc: the report has a document type declaration")
	// ErrArchive reports an archive that is damaged, encrypted, holds anything
	// but one file, or holds another archive.
	ErrArchive = errors.New("dmarc: unacceptable archive")
	// ErrTooLarge reports XML over Options.MaxXMLBytes.
	ErrTooLarge = errors.New("dmarc: report too large")
	// ErrTooManyRecords reports more records than Options.MaxRecords.
	ErrTooManyRecords = errors.New("dmarc: too many records")
)

const (
	defaultMaxXMLBytes = 20 << 20
	defaultMaxRecords  = 100000
)

// Options bounds the reader. The zero value, and a nil *Options, use the
// defaults.
type Options struct {
	// Mime bounds the MIME parser of ParseMessage. Nil uses its defaults. Its
	// CharsetDecoder also reads an XML encoding the mime package does not know.
	Mime *mime.Options
	// MaxXMLBytes is the most decompressed bytes read, for all the candidate
	// parts of a message together. Default 20 MiB.
	MaxXMLBytes int64
	// MaxRecords is the most records in one report, skipped ones included.
	// Default 100000.
	MaxRecords int
}

func (o *Options) limits() Options {
	var out Options
	if o != nil {
		out = *o
	}
	if out.MaxXMLBytes <= 0 {
		out.MaxXMLBytes = defaultMaxXMLBytes
	}
	if out.MaxRecords <= 0 {
		out.MaxRecords = defaultMaxRecords
	}
	return out
}

// Report is an aggregate report. Text is trimmed, with inner white space
// collapsed to one space.
type Report struct {
	// OrgName, Email, ExtraContactInfo and ReportID describe the reporter and
	// name the report.
	OrgName, Email, ExtraContactInfo, ReportID string
	// Begin and End are the period of the report, in UTC.
	Begin, End time.Time
	// Errors are the error elements the reporter wrote, followed by one entry
	// for each record skipped because its source_ip is not an IP address. Those
	// entries start with "dmarc: ".
	Errors []string
	// Policy is the DMARC policy the reporter found in DNS.
	Policy PolicyPublished
	// Records are the rows of the report.
	Records []Record
}

// PolicyPublished is the policy the reporter applied. Text is lowercased, and
// empty when absent.
type PolicyPublished struct {
	// Domain is the domain the report is about; the others are the DMARC tags
	// of the same names.
	Domain, ADKIM, ASPF, P, SP, NP, Fo string
	// Pct is the pct tag, 100 when absent.
	Pct int
	// Testing is the t tag of the later schema, "y" or "n".
	Testing string
}

// Record is one row: the messages of one source with the same outcome.
type Record struct {
	// SourceIP is the address in canonical form, an IPv4-mapped IPv6 address as
	// IPv4.
	SourceIP string
	// Count is the number of messages.
	Count int
	// Disposition is what was done with the messages: "none", "quarantine" or
	// "reject". The "pass" of the later schema, no action on a message that
	// passed, is read as "none".
	Disposition string
	// DKIM and SPF are the aligned results of policy_evaluated, "pass" or
	// "fail".
	DKIM, SPF string
	// Reasons say why the disposition differs from the policy.
	Reasons []Reason
	// HeaderFrom, EnvelopeFrom and EnvelopeTo are the domains of the messages,
	// lowercased.
	HeaderFrom, EnvelopeFrom, EnvelopeTo string
	// DKIMResults and SPFResults are the raw checks, before alignment.
	DKIMResults []DKIMResult
	SPFResults  []SPFResult
}

// Reason is a policy override reason.
type Reason struct {
	// Type is "forwarded", "local_policy", "mailing_list" and the like,
	// lowercased.
	Type string
	// Comment is free text of the reporter.
	Comment string
}

// DKIMResult is the check of one DKIM signature.
type DKIMResult struct {
	// Domain is the signing domain, lowercased.
	Domain string
	// Selector is the selector as reported.
	Selector string
	// Result is "pass", "fail", "none", "neutral" and the like, lowercased.
	Result string
	// HumanResult is free text of the reporter.
	HumanResult string
}

// SPFResult is one SPF check.
type SPFResult struct {
	// Domain is the domain checked, lowercased.
	Domain string
	// Scope is "mfrom" or "helo", lowercased, empty when absent.
	Scope string
	// Result is "pass", "fail", "softfail" and the like, lowercased.
	Result string
}

// ParseMessage finds the aggregate report in an e-mail and reads it.
//
// It looks at every part, the body of a message with a single part included,
// whose type is zip, gzip or XML, or application/octet-stream with a file name
// that ends in .xml, .gz or .zip. The first part that is a report wins. When
// none is, the error is that of the first part that failed for another reason,
// or ErrNotReport.
func ParseMessage(raw []byte, opts *Options) (*Report, error) {
	o := opts.limits()
	root, err := mime.ParseEntity(raw, o.Mime)
	if err != nil {
		return nil, err
	}
	var (
		rep    *Report
		failed error
		budget = o.MaxXMLBytes
	)
	root.Walk(func(e *mime.Entity) bool {
		if !candidate(e) {
			return true
		}
		r, err := parse(e.Body, &o, &budget)
		if err == nil {
			rep = r
			return false
		}
		if failed == nil && !errors.Is(err, ErrNotReport) {
			failed = err
		}
		return budget > 0
	})
	switch {
	case rep != nil:
		return rep, nil
	case failed != nil:
		return nil, failed
	}
	return nil, ErrNotReport
}

// candidate reports whether a part may hold a report.
func candidate(e *mime.Entity) bool {
	switch e.MediaType {
	case "application/zip", "application/x-zip", "application/x-zip-compressed",
		"application/gzip", "application/x-gzip", "application/xml", "text/xml":
		return true
	case "application/octet-stream":
		name := strings.ToLower(strings.TrimSpace(e.Filename()))
		return strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".zip")
	}
	return false
}

// Parse reads one report from XML, gzip or zip bytes, told apart by their first
// bytes. It returns ErrNotReport for anything that is not a report at all.
func Parse(b []byte, opts *Options) (*Report, error) {
	o := opts.limits()
	budget := o.MaxXMLBytes
	return parse(b, &o, &budget)
}

// parse reads one report and takes the XML bytes it read from budget.
func parse(b []byte, o *Options, budget *int64) (*Report, error) {
	doc, err := unpack(b, budget)
	if err != nil {
		return nil, err
	}
	doc = bytes.TrimPrefix(doc, []byte("\xef\xbb\xbf"))
	doc = bytes.TrimLeft(doc, " \t\r\n")
	if len(doc) == 0 || doc[0] != '<' {
		return nil, ErrNotReport
	}
	return parseXML(doc, o)
}

func isGzip(b []byte) bool { return bytes.HasPrefix(b, []byte{0x1f, 0x8b}) }

// isZip matches a local file header, and the end record that opens an empty
// archive.
func isZip(b []byte) bool {
	return bytes.HasPrefix(b, []byte("PK\x03\x04")) || bytes.HasPrefix(b, []byte("PK\x05\x06"))
}

// unpack returns the document in b, decompressed when b is an archive.
func unpack(b []byte, budget *int64) ([]byte, error) {
	var (
		doc []byte
		err error
	)
	switch {
	case isGzip(b):
		doc, err = gunzip(b, budget)
	case isZip(b):
		doc, err = unzip(b, budget)
	default:
		if int64(len(b)) > *budget {
			*budget = 0
			return nil, ErrTooLarge
		}
		*budget -= int64(len(b))
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if isGzip(doc) || isZip(doc) {
		return nil, fmt.Errorf("%w: an archive inside an archive", ErrArchive)
	}
	return doc, nil
}

func gunzip(b []byte, budget *int64) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchive, err)
	}
	return readLimited(r, budget)
}

func unzip(b []byte, budget *int64) ([]byte, error) {
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	// The name inside the archive is never used as a path.
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, fmt.Errorf("%w: %v", ErrArchive, err)
	}
	if len(r.File) != 1 || r.File[0].FileInfo().IsDir() {
		return nil, fmt.Errorf("%w: a zip must hold exactly one file, this one has %d entries", ErrArchive, len(r.File))
	}
	f := r.File[0]
	if f.Flags&1 != 0 {
		return nil, fmt.Errorf("%w: the file is encrypted", ErrArchive)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchive, err)
	}
	defer rc.Close()
	return readLimited(rc, budget)
}

// readLimited reads r to its end and stops one byte past the budget. The sizes
// an archive declares are not trusted.
func readLimited(r io.Reader, budget *int64) ([]byte, error) {
	limit := min(*budget, math.MaxInt64-1)
	doc, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(doc)) > limit {
		*budget = 0
		return nil, ErrTooLarge
	}
	*budget -= int64(len(doc))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrArchive, err)
	}
	return doc, nil
}
