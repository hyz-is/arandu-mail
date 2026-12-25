package dmarc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/hyz-is/arandu-mail/mime"
)

const (
	// maxDepth is the deepest nesting read. The schema needs 5 levels.
	maxDepth = 32
	// maxTokenBytes bounds one tag, comment or run of text, because
	// encoding/xml holds a whole token, with every attribute, in memory.
	maxTokenBytes = 1 << 20
	// maxUnix is the last second of the year 9999, the last one that RFC 3339
	// and JSON can write.
	maxUnix = 253402300799
)

var errTokenTooLong = errors.New("a tag or a text is too long")

// source feeds the decoder and fails when one token takes too many bytes. It is
// an io.ByteReader, so the decoder reads it with no buffer in between.
type source struct {
	b         []byte
	pos, mark int
}

func (s *source) ReadByte() (byte, error) {
	if s.pos >= len(s.b) {
		return 0, io.EOF
	}
	if s.pos-s.mark >= maxTokenBytes {
		return 0, errTokenTooLong
	}
	c := s.b[s.pos]
	s.pos++
	return c, nil
}

func (s *source) Read(p []byte) (int, error) {
	if s.pos >= len(s.b) {
		return 0, io.EOF
	}
	n := copy(p, s.b[s.pos:])
	s.pos += n
	return n, nil
}

// reader walks the document. Every token goes through next, which is where a
// document type declaration and deep nesting are refused.
type reader struct {
	dec   *xml.Decoder
	src   *source
	opt   *Options
	depth int
}

func parseXML(doc []byte, o *Options) (*Report, error) {
	r := &reader{src: &source{b: doc}, opt: o}
	r.dec = xml.NewDecoder(r.src)
	r.dec.CharsetReader = r.charset

	for {
		tok, err := r.next()
		if errors.Is(err, io.EOF) {
			return nil, ErrNotReport
		}
		if err != nil {
			return nil, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !strings.EqualFold(start.Name.Local, "feedback") {
			return nil, ErrNotReport
		}
		break
	}
	rep, err := r.feedback()
	if err != nil {
		return nil, err
	}
	for {
		tok, err := r.next()
		if errors.Is(err, io.EOF) {
			return rep, nil
		}
		if err != nil {
			return nil, err
		}
		if _, ok := tok.(xml.StartElement); ok {
			return nil, invalid("an element after the report")
		}
	}
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// charset converts the rest of a document that declares an encoding other than
// UTF-8.
func (r *reader) charset(label string, _ io.Reader) (io.Reader, error) {
	rest := r.src.b[r.src.pos:]
	text, ok := mime.DecodeCharset(label, rest)
	if !ok && r.opt.Mime != nil && r.opt.Mime.CharsetDecoder != nil {
		text, ok = r.opt.Mime.CharsetDecoder(label, rest)
	}
	if !ok {
		return nil, errors.New("unknown encoding")
	}
	r.src = &source{b: []byte(text)}
	return r.src, nil
}

// next returns the next token, and io.EOF only at the end of a complete
// document.
func (r *reader) next() (xml.Token, error) {
	r.src.mark = r.src.pos
	tok, err := r.dec.Token()
	if err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	switch tok.(type) {
	case xml.Directive:
		return nil, ErrDTD
	case xml.StartElement:
		if r.depth++; r.depth > maxDepth {
			return nil, invalid("nesting too deep")
		}
	case xml.EndElement:
		r.depth--
	}
	return tok, nil
}

// children calls fn with the lowercased name of each child of the element that
// was just opened, and returns after its end tag. The namespace is not read. fn
// reads the child up to its end tag, or returns false for a child it does not
// know, which is then skipped.
func (r *reader) children(fn func(name string) (known bool, err error)) error {
	for {
		tok, err := r.next()
		if err != nil {
			return err
		}
		switch tok := tok.(type) {
		case xml.EndElement:
			return nil
		case xml.StartElement:
			known, err := fn(strings.ToLower(tok.Name.Local))
			if err != nil {
				return err
			}
			if !known {
				if _, err := r.text(); err != nil {
					return err
				}
			}
		}
	}
}

// text reads the element that was just opened up to its end tag and returns its
// own text, without that of its children, with white space collapsed.
func (r *reader) text() (string, error) {
	var sb strings.Builder
	for level := 1; level > 0; {
		tok, err := r.next()
		if err != nil {
			return "", err
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			level++
		case xml.EndElement:
			level--
		case xml.CharData:
			if level == 1 {
				sb.Write(tok)
			}
		}
	}
	return strings.Join(strings.Fields(sb.String()), " "), nil
}

// fields reads the children of the element that was just opened into the
// strings that into names, and skips the others.
func (r *reader) fields(into map[string]*string) error {
	return r.children(func(name string) (bool, error) {
		dst, ok := into[name]
		if !ok {
			return false, nil
		}
		var err error
		*dst, err = r.text()
		return true, err
	})
}

func lower(values ...*string) {
	for _, v := range values {
		*v = strings.ToLower(*v)
	}
}

func (r *reader) feedback() (*Report, error) {
	rep := &Report{}
	var skipped []string
	seen := 0
	err := r.children(func(name string) (bool, error) {
		switch name {
		case "report_metadata":
			return true, r.metadata(rep)
		case "policy_published":
			return true, r.policy(&rep.Policy)
		case "record":
			if seen++; seen > r.opt.MaxRecords {
				return true, ErrTooManyRecords
			}
			rec, err := r.record(seen)
			if err != nil {
				return true, err
			}
			ip, err := netip.ParseAddr(rec.SourceIP)
			if err != nil || ip.Zone() != "" {
				skipped = append(skipped, fmt.Sprintf("dmarc: record %d skipped: invalid source_ip", seen))
				return true, nil
			}
			rec.SourceIP = ip.Unmap().String()
			rep.Records = append(rep.Records, rec)
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	if rep.Begin.IsZero() || rep.End.IsZero() {
		return nil, invalid("no date_range")
	}
	if rep.Begin.After(rep.End) {
		return nil, invalid("date_range begins after it ends")
	}
	if rep.Policy.Domain == "" {
		return nil, invalid("no domain in policy_published")
	}
	rep.Errors = append(rep.Errors, skipped...)
	return rep, nil
}

func (r *reader) metadata(rep *Report) error {
	single := map[string]*string{
		"org_name": &rep.OrgName, "email": &rep.Email,
		"extra_contact_info": &rep.ExtraContactInfo, "report_id": &rep.ReportID,
	}
	return r.children(func(name string) (bool, error) {
		switch name {
		case "date_range":
			var begin, end string
			err := r.fields(map[string]*string{"begin": &begin, "end": &end})
			if err != nil {
				return true, err
			}
			if rep.Begin, err = unixTime("begin", begin); err != nil {
				return true, err
			}
			rep.End, err = unixTime("end", end)
			return true, err
		case "error":
			s, err := r.text()
			if s != "" {
				rep.Errors = append(rep.Errors, s)
			}
			return true, err
		}
		dst, ok := single[name]
		if !ok {
			return false, nil
		}
		var err error
		*dst, err = r.text()
		return true, err
	})
}

func unixTime(name, s string) (time.Time, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > maxUnix {
		return time.Time{}, invalid("date_range %s is not a time in unix seconds", name)
	}
	return time.Unix(n, 0).UTC(), nil
}

func (r *reader) policy(p *PolicyPublished) error {
	var pct string
	err := r.fields(map[string]*string{
		"domain": &p.Domain, "adkim": &p.ADKIM, "aspf": &p.ASPF, "p": &p.P, "sp": &p.SP,
		"np": &p.NP, "fo": &p.Fo, "testing": &p.Testing, "pct": &pct,
	})
	if err != nil {
		return err
	}
	lower(&p.Domain, &p.ADKIM, &p.ASPF, &p.P, &p.SP, &p.NP, &p.Fo, &p.Testing)
	p.Pct = 100
	if pct != "" {
		n, err := strconv.Atoi(pct)
		if err != nil || n < 0 || n > 100 {
			return invalid("pct is not a number from 0 to 100")
		}
		p.Pct = n
	}
	return nil
}

func (r *reader) record(number int) (Record, error) {
	var rec Record
	var count string
	err := r.children(func(name string) (bool, error) {
		switch name {
		case "row":
			return true, r.row(&rec, &count)
		case "identifiers":
			return true, r.fields(map[string]*string{
				"header_from": &rec.HeaderFrom, "envelope_from": &rec.EnvelopeFrom, "envelope_to": &rec.EnvelopeTo,
			})
		case "auth_results":
			return true, r.authResults(&rec)
		}
		return false, nil
	})
	if err != nil {
		return rec, err
	}
	rec.Count, err = strconv.Atoi(count)
	if err != nil || rec.Count < 0 {
		return rec, invalid("record %d: count is not a number of messages", number)
	}
	lower(&rec.Disposition, &rec.DKIM, &rec.SPF, &rec.HeaderFrom, &rec.EnvelopeFrom, &rec.EnvelopeTo)
	if rec.Disposition == "pass" {
		rec.Disposition = "none"
	}
	return rec, nil
}

func (r *reader) row(rec *Record, count *string) error {
	return r.children(func(name string) (bool, error) {
		var err error
		switch name {
		case "source_ip":
			rec.SourceIP, err = r.text()
		case "count":
			*count, err = r.text()
		case "policy_evaluated":
			err = r.evaluated(rec)
		default:
			return false, nil
		}
		return true, err
	})
}

func (r *reader) evaluated(rec *Record) error {
	return r.children(func(name string) (bool, error) {
		var err error
		switch name {
		case "disposition":
			rec.Disposition, err = r.text()
		case "dkim":
			rec.DKIM, err = r.text()
		case "spf":
			rec.SPF, err = r.text()
		case "reason":
			var x Reason
			err = r.fields(map[string]*string{"type": &x.Type, "comment": &x.Comment})
			lower(&x.Type)
			if x != (Reason{}) {
				rec.Reasons = append(rec.Reasons, x)
			}
		default:
			return false, nil
		}
		return true, err
	})
}

// authResults reads the raw checks. An element with nothing in it is dropped.
func (r *reader) authResults(rec *Record) error {
	return r.children(func(name string) (bool, error) {
		var err error
		switch name {
		case "dkim":
			var x DKIMResult
			err = r.fields(map[string]*string{
				"domain": &x.Domain, "selector": &x.Selector, "result": &x.Result, "human_result": &x.HumanResult,
			})
			lower(&x.Domain, &x.Result)
			if x != (DKIMResult{}) {
				rec.DKIMResults = append(rec.DKIMResults, x)
			}
		case "spf":
			var x SPFResult
			err = r.fields(map[string]*string{"domain": &x.Domain, "scope": &x.Scope, "result": &x.Result})
			lower(&x.Domain, &x.Scope, &x.Result)
			if x != (SPFResult{}) {
				rec.SPFResults = append(rec.SPFResults, x)
			}
		default:
			return false, nil
		}
		return true, err
	})
}
