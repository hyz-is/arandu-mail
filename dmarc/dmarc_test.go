package dmarc_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hyz-is/arandu-mail/dmarc"
	"github.com/hyz-is/arandu-mail/mime"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gz(t testing.TB, name string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = name
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type entry struct {
	name string
	body []byte
}

func zipped(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wrap64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var sb strings.Builder
	for len(s) > 76 {
		sb.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	return sb.String() + s + "\r\n"
}

// part is one MIME part; an empty name leaves the file name out.
func part(mediaType, name string, body []byte) string {
	h := "Content-Type: " + mediaType + "\r\nContent-Transfer-Encoding: base64\r\n"
	if name != "" {
		h += "Content-Disposition: attachment; filename=\"" + name + "\"\r\n"
	}
	return h + "\r\n" + wrap64(body)
}

const head = "From: dmarc@receiver.example\r\nTo: token@reports.example.com\r\nSubject: Report domain: example.com\r\nMIME-Version: 1.0\r\n"

// single is a message whose body is the report.
func single(p string) []byte { return []byte(head + p) }

// mixed is a message with a text part and the given parts.
func mixed(parts ...string) []byte {
	s := head + "Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n"
	for _, p := range parts {
		s += "--b1\r\n" + p
	}
	return []byte(s + "--b1--\r\n")
}

// document is a small report with places to put variations in.
func document(prolog, metadata, policy, records string) string {
	return prolog + "<feedback><report_metadata><org_name>r</org_name><report_id>1</report_id>" + metadata +
		"</report_metadata><policy_published><domain>example.com</domain>" + policy + "</policy_published>" + records + "</feedback>"
}

const dates = "<date_range><begin>1798070400</begin><end>1798156799</end></date_range>"

func row(ip, count string) string {
	return "<record><row><source_ip>" + ip + "</source_ip><count>" + count +
		"</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>" +
		"<identifiers><header_from>example.com</header_from></identifiers></record>"
}

func parseString(t *testing.T, s string, o *dmarc.Options) *dmarc.Report {
	t.Helper()
	rep, err := dmarc.Parse([]byte(s), o)
	if err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return rep
}

func TestReadsTheGoogleReport(t *testing.T) {
	got, err := dmarc.Parse(fixture(t, "google.xml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &dmarc.Report{
		OrgName: "google.com", Email: "noreply-dmarc-support@google.com",
		ExtraContactInfo: "https://support.google.com/a/answer/2466580", ReportID: "1234567890123456789",
		Begin:  time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
		End:    time.Date(2026, 12, 24, 23, 59, 59, 0, time.UTC),
		Policy: dmarc.PolicyPublished{Domain: "example.com", ADKIM: "r", ASPF: "r", P: "quarantine", SP: "quarantine", NP: "reject", Pct: 50},
		Records: []dmarc.Record{
			{
				SourceIP: "192.0.2.10", Count: 12, Disposition: "none", DKIM: "pass", SPF: "pass", HeaderFrom: "example.com",
				DKIMResults: []dmarc.DKIMResult{
					{Domain: "example.com", Selector: "meeng", Result: "pass"},
					{Domain: "mailer.example.net", Selector: "s1", Result: "pass"},
				},
				SPFResults: []dmarc.SPFResult{{Domain: "mail.example.com", Result: "pass"}},
			},
			{
				SourceIP: "2001:db8::25", Count: 3, Disposition: "none", DKIM: "fail", SPF: "fail", HeaderFrom: "example.com",
				Reasons:    []dmarc.Reason{{Type: "local_policy", Comment: "arc=pass"}},
				SPFResults: []dmarc.SPFResult{{Domain: "list.example.org", Result: "softfail"}},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestReadsTheMicrosoftReport(t *testing.T) {
	rep, err := dmarc.Parse(fixture(t, "microsoft.xml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OrgName != "Outlook.com" || rep.Policy.Fo != "1" || rep.Policy.P != "reject" || len(rep.Records) != 1 {
		t.Fatalf("%+v", rep)
	}
	want := dmarc.Record{
		SourceIP: "198.51.100.7", Count: 1, Disposition: "reject", DKIM: "fail", SPF: "fail",
		HeaderFrom: "example.com", EnvelopeFrom: "forged.example.net", EnvelopeTo: "outlook.com",
		DKIMResults: []dmarc.DKIMResult{{Domain: "example.com", Selector: "meeng", Result: "fail", HumanResult: "signature did not verify"}},
		SPFResults:  []dmarc.SPFResult{{Domain: "forged.example.net", Scope: "mfrom", Result: "none"}},
	}
	if !reflect.DeepEqual(rep.Records[0], want) {
		t.Errorf("got  %+v\nwant %+v", rep.Records[0], want)
	}
}

func TestReadsTheYahooAndZohoReports(t *testing.T) {
	yahoo, err := dmarc.Parse(fixture(t, "yahoo.xml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if yahoo.OrgName != "Yahoo" || yahoo.End.Unix() != 1798156799 || yahoo.Policy.SP != "" || yahoo.Records[0].Count != 4 {
		t.Errorf("%+v", yahoo)
	}
	zoho, err := dmarc.Parse(fixture(t, "zoho.xml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if zoho.OrgName != "zoho.com" || zoho.Policy.ADKIM != "s" || zoho.Policy.Fo != "1:d:s" || zoho.Records[0].EnvelopeFrom != "example.com" {
		t.Errorf("%+v", zoho)
	}
}

func TestReadsTheLaterSchema(t *testing.T) {
	rep, err := dmarc.Parse(fixture(t, "dmarc2.xml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := dmarc.PolicyPublished{Domain: "example.com", ADKIM: "r", ASPF: "r", P: "reject", SP: "quarantine", NP: "reject", Fo: "1", Pct: 100, Testing: "y"}
	if rep.Policy != want {
		t.Errorf("policy = %+v", rep.Policy)
	}
	if !reflect.DeepEqual(rep.Errors, []string{"DNS timeout for one lookup"}) {
		t.Errorf("errors = %q", rep.Errors)
	}
	if len(rep.Records) != 1 || rep.Records[0].Disposition != "none" || rep.Records[0].DKIMResults != nil {
		t.Errorf("records = %+v", rep.Records)
	}
}

func TestParseMessageFindsTheReport(t *testing.T) {
	doc := fixture(t, "google.xml")
	z := zipped(t, entry{"receiver.example!example.com!1798070400!1798156799.xml", doc})
	g := gz(t, "report.xml", doc)
	for name, raw := range map[string][]byte{
		"zip as the body":           single(part("application/zip", "r.zip", z)),
		"gzip as the body":          single(part("application/gzip", "r.xml.gz", g)),
		"gzip without a file name":  mixed(part("application/x-gzip", "", gz(t, "", doc))),
		"zip attachment":            mixed(part("application/zip", "r.zip", z)),
		"x-zip-compressed":          mixed(part("application/x-zip-compressed", "r.zip", z)),
		"application/xml":           mixed(part("application/xml", "r.xml", doc)),
		"text/xml":                  mixed(part("text/xml; charset=utf-8", "", doc)),
		"octet-stream .xml":         mixed(part("application/octet-stream", "R.XML", doc)),
		"octet-stream .xml.gz":      mixed(part("application/octet-stream", "r.xml.gz", g)),
		"octet-stream .gz":          mixed(part("application/octet-stream", "r.gz", g)),
		"octet-stream .zip":         mixed(part("application/octet-stream", "r.zip", z)),
		"a zip labelled as gzip":    mixed(part("application/gzip", "r.gz", z)),
		"after a part that is not":  mixed(part("application/xml", "a.xml", []byte("<other/>")), part("application/zip", "r.zip", z)),
		"after a part that is bad":  mixed(part("application/zip", "a.zip", []byte("PK\x03\x04junk")), part("application/zip", "r.zip", z)),
		"xml as the unencoded body": []byte(head + "Content-Type: text/xml\r\n\r\n" + string(doc)),
	} {
		rep, err := dmarc.ParseMessage(raw, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if rep.ReportID != "1234567890123456789" || len(rep.Records) != 2 {
			t.Errorf("%s: %+v", name, rep)
		}
	}
}

func TestParseMessageWithoutAReport(t *testing.T) {
	doc := fixture(t, "google.xml")
	for name, raw := range map[string][]byte{
		"empty":                       nil,
		"ordinary mail":               []byte(head + "\r\nhello"),
		"octet-stream without a name": mixed(part("application/octet-stream", "", doc)),
		"octet-stream, other name":    mixed(part("application/octet-stream", "r.bin", doc)),
		"another XML document":        mixed(part("application/xml", "a.xml", []byte("<invoice/>"))),
		"a TLS report":                mixed(part("application/gzip", "a.json.gz", gz(t, "", []byte(`{"organization-name":"r"}`)))),
	} {
		if _, err := dmarc.ParseMessage(raw, nil); !errors.Is(err, dmarc.ErrNotReport) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := mixed(part("application/zip", "r.zip", []byte("PK\x03\x04junk")), part("application/xml", "a.xml", []byte("<other/>")))
	if _, err := dmarc.ParseMessage(bad, nil); !errors.Is(err, dmarc.ErrArchive) {
		t.Errorf("a damaged archive: %v", err)
	}
	if _, err := dmarc.ParseMessage(bad, &dmarc.Options{Mime: &mime.Options{MaxSize: 10}}); !errors.Is(err, mime.ErrTooLarge) {
		t.Errorf("the MIME limits are not used: %v", err)
	}
}

func TestToleratesTheVariationsOfReporters(t *testing.T) {
	rep := parseString(t, document("\xef\xbb\xbf\n<?xml version=\"1.0\"?>", dates,
		"<P> Reject </P><adkim>R</adkim>",
		"<record><ROW><source_ip>\n ::ffff:192.0.2.1 </source_ip><count> 5\n</count><policy_evaluated><disposition>Quarantine</disposition>"+
			"<dkim> PASS</dkim><spf>Fail</spf></policy_evaluated></ROW><identifiers><header_from>Example.COM</header_from></identifiers></record>"), nil)
	if rep.Policy.P != "reject" || rep.Policy.ADKIM != "r" || rep.Policy.Pct != 100 {
		t.Errorf("policy = %+v", rep.Policy)
	}
	want := dmarc.Record{SourceIP: "192.0.2.1", Count: 5, Disposition: "quarantine", DKIM: "pass", SPF: "fail", HeaderFrom: "example.com"}
	if len(rep.Records) != 1 || !reflect.DeepEqual(rep.Records[0], want) {
		t.Errorf("records = %+v", rep.Records)
	}

	if rep := parseString(t, document("", dates, "<pct></pct>", ""), nil); rep.Policy.Pct != 100 || rep.Records != nil {
		t.Errorf("empty pct, no record: %+v", rep)
	}
	if rep := parseString(t, document("", dates, "<pct>0</pct>", ""), nil); rep.Policy.Pct != 0 {
		t.Errorf("pct = %d, want 0", rep.Policy.Pct)
	}

	prefixed := strings.NewReplacer("</", "</d:", "<", "<d:").Replace(document("", dates, "", row("192.0.2.1", "1")))
	prefixed = strings.Replace(prefixed, "<d:feedback>", `<d:feedback xmlns:d="urn:ietf:params:xml:ns:dmarc-2.0">`, 1)
	if rep := parseString(t, prefixed, nil); len(rep.Records) != 1 {
		t.Errorf("prefixed namespace: %+v", rep)
	}
}

func TestReadsOtherEncodings(t *testing.T) {
	body := document("", dates+"<email>caf\xe9@receiver.example</email>", "", "")
	rep := parseString(t, `<?xml version="1.0" encoding="ISO-8859-1"?>`+body, nil)
	if rep.Email != "café@receiver.example" {
		t.Errorf("email = %q", rep.Email)
	}
	other := []byte(`<?xml version="1.0" encoding="x-other"?>` + body)
	if _, err := dmarc.Parse(other, nil); !errors.Is(err, dmarc.ErrInvalid) {
		t.Errorf("unknown encoding: %v", err)
	}
	decoder := func(_ string, b []byte) (string, bool) { return strings.ReplaceAll(string(b), "\xe9", "e"), true }
	got, err := dmarc.Parse(other, &dmarc.Options{Mime: &mime.Options{CharsetDecoder: decoder}})
	if err != nil || got.Email != "cafe@receiver.example" {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestSkipsRecordsWithAnInvalidAddress(t *testing.T) {
	rep := parseString(t, document("", dates+"<error>theirs</error>", "",
		row("not-an-ip", "1")+row("192.0.2.1", "2")+row("", "3")+row("fe80::1%eth0", "4")), nil)
	if len(rep.Records) != 1 || rep.Records[0].Count != 2 {
		t.Errorf("records = %+v", rep.Records)
	}
	want := []string{
		"theirs",
		"dmarc: record 1 skipped: invalid source_ip",
		"dmarc: record 3 skipped: invalid source_ip",
		"dmarc: record 4 skipped: invalid source_ip",
	}
	if !reflect.DeepEqual(rep.Errors, want) {
		t.Errorf("errors = %q", rep.Errors)
	}
}

func TestRefusesInvalidReports(t *testing.T) {
	ok := row("192.0.2.1", "1")
	valid := document("", dates, "", ok)
	period := func(begin, end string) string {
		return document("", "<date_range><begin>"+begin+"</begin><end>"+end+"</end></date_range>", "", ok)
	}
	entity := `<!DOCTYPE feedback [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>`
	for name, c := range map[string]struct {
		in   string
		want error
	}{
		"a negative count":          {document("", dates, "", row("192.0.2.1", "-1")), dmarc.ErrInvalid},
		"a count that is text":      {document("", dates, "", row("192.0.2.1", "many")), dmarc.ErrInvalid},
		"no count":                  {document("", dates, "", row("192.0.2.1", "")), dmarc.ErrInvalid},
		"a count that overflows":    {document("", dates, "", row("192.0.2.1", "99999999999999999999")), dmarc.ErrInvalid},
		"begin after end":           {period("1798156799", "1798070400"), dmarc.ErrInvalid},
		"a date that is text":       {period("today", "1798070400"), dmarc.ErrInvalid},
		"a date past the year 9999": {period("1", "253402300800"), dmarc.ErrInvalid},
		"no date range":             {document("", "", "", ok), dmarc.ErrInvalid},
		"no policy domain":          {strings.Replace(valid, "<domain>example.com</domain>", "", 1), dmarc.ErrInvalid},
		"pct over 100":              {document("", dates, "<pct>101</pct>", ok), dmarc.ErrInvalid},
		"truncated":                 {valid[:len(valid)-20], dmarc.ErrInvalid},
		"a second report":           {valid + valid, dmarc.ErrInvalid},
		"an undefined entity":       {document("", dates+"<email>&xxe;</email>", "", ok), dmarc.ErrInvalid},
		"deep nesting":              {document("", dates+strings.Repeat("<x>", 100)+strings.Repeat("</x>", 100), "", ok), dmarc.ErrInvalid},
		"a huge tag":                {document("", dates+"<x "+strings.Repeat(`a="" `, 300000)+"/>", "", ok), dmarc.ErrInvalid},
		"a DTD":                     {document("<!DOCTYPE feedback>", dates, "", ok), dmarc.ErrDTD},
		"entities":                  {document(entity, dates+"<email>&b;</email>", "", ok), dmarc.ErrDTD},
		"an external entity":        {document(`<!DOCTYPE f [<!ENTITY x SYSTEM "file:///etc/passwd">]>`, dates, "", ok), dmarc.ErrDTD},
		"a DTD inside":              {document("", dates+"<x><!DOCTYPE x></x>", "", ok), dmarc.ErrDTD},
		"a DTD after":               {valid + "<!DOCTYPE feedback>", dmarc.ErrDTD},
		"empty":                     {"", dmarc.ErrNotReport},
		"text":                      {"hello", dmarc.ErrNotReport},
		"another document":          {"<html/>", dmarc.ErrNotReport},
		"only a comment":            {"<!-- a -->", dmarc.ErrNotReport},
	} {
		if rep, err := dmarc.Parse([]byte(c.in), nil); !errors.Is(err, c.want) || rep != nil {
			t.Errorf("%s: %v, %v; want %v", name, rep, err, c.want)
		}
	}
}

func TestRefusesUnacceptableArchives(t *testing.T) {
	doc := fixture(t, "google.xml")
	one := entry{"r.xml", doc}
	whole := zipped(t, one)
	encrypted := bytes.Clone(whole)
	encrypted[6] |= 1                                              // the flags of the local header
	encrypted[bytes.Index(encrypted, []byte("PK\x01\x02"))+8] |= 1 // and of the central directory
	corrupt := gz(t, "", doc)
	corrupt[len(corrupt)-5] ^= 0xff // the checksum
	for name, in := range map[string][]byte{
		"two files":      zipped(t, one, entry{"s.xml", doc}),
		"no file":        zipped(t),
		"a directory":    zipped(t, entry{"dir/", nil}),
		"zip in zip":     zipped(t, entry{"r.zip", whole}),
		"gzip in zip":    zipped(t, entry{"r.xml.gz", gz(t, "", doc)}),
		"zip in gzip":    gz(t, "", whole),
		"gzip in gzip":   gz(t, "", gz(t, "", doc)),
		"encrypted zip":  encrypted,
		"truncated zip":  whole[:len(whole)-30],
		"truncated gzip": gz(t, "", doc)[:200],
		"bad checksum":   corrupt,
		"gzip magic":     {0x1f, 0x8b},
	} {
		if _, err := dmarc.Parse(in, nil); !errors.Is(err, dmarc.ErrArchive) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLimitsTheDecompressedSize(t *testing.T) {
	doc := fixture(t, "google.xml")
	size := int64(len(doc))
	for name, in := range map[string][]byte{"xml": doc, "gzip": gz(t, "", doc), "zip": zipped(t, entry{"r.xml", doc})} {
		for _, limit := range []int64{size, math.MaxInt64} {
			if _, err := dmarc.Parse(in, &dmarc.Options{MaxXMLBytes: limit}); err != nil {
				t.Errorf("%s with a limit of %d: %v", name, limit, err)
			}
		}
		if _, err := dmarc.Parse(in, &dmarc.Options{MaxXMLBytes: size - 1}); !errors.Is(err, dmarc.ErrTooLarge) {
			t.Errorf("%s one byte over: %v", name, err)
		}
	}

	bomb := make([]byte, 21<<20)
	for name, in := range map[string][]byte{"gzip": gz(t, "", bomb), "zip": zipped(t, entry{"r.xml", bomb})} {
		if _, err := dmarc.Parse(in, nil); !errors.Is(err, dmarc.ErrTooLarge) {
			t.Errorf("%s bomb with the default limit: %v", name, err)
		}
	}
}

// A zip that declares a small size is still measured by what comes out of it.
func TestDoesNotTrustTheDeclaredSize(t *testing.T) {
	in := zipped(t, entry{"r.xml", make([]byte, 1<<20)})
	central := bytes.Index(in, []byte("PK\x01\x02"))
	copy(in[central+24:], []byte{1, 0, 0, 0})
	if _, err := dmarc.Parse(in, &dmarc.Options{MaxXMLBytes: 1000}); err == nil || errors.Is(err, dmarc.ErrNotReport) {
		t.Errorf("a zip with a false size: %v", err)
	}
}

// Many parts share one limit, or a message could multiply it.
func TestThePartsOfAMessageShareTheLimit(t *testing.T) {
	other := []byte("<other>" + strings.Repeat("a", 1000) + "</other>")
	p := part("application/gzip", "a.gz", gz(t, "", other))
	report := part("application/gzip", "r.gz", gz(t, "", fixture(t, "google.xml")))
	raw := mixed(p, p, p, p, p, report)
	if _, err := dmarc.ParseMessage(raw, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := dmarc.ParseMessage(raw, &dmarc.Options{MaxXMLBytes: 4000}); !errors.Is(err, dmarc.ErrTooLarge) {
		t.Errorf("got %v", err)
	}
}

func TestLimitsTheRecords(t *testing.T) {
	in := []byte(document("", dates, "", row("192.0.2.1", "1")+row("bad", "1")+row("192.0.2.2", "1")))
	if rep, err := dmarc.Parse(in, &dmarc.Options{MaxRecords: 3}); err != nil || len(rep.Records) != 2 {
		t.Errorf("%+v, %v", rep, err)
	}
	if _, err := dmarc.Parse(in, &dmarc.Options{MaxRecords: 2}); !errors.Is(err, dmarc.ErrTooManyRecords) {
		t.Errorf("got %v", err)
	}
}

func check(t *testing.T, rep *dmarc.Report, err error) {
	if err != nil {
		if rep != nil {
			t.Fatal("a report and an error")
		}
		return
	}
	if rep.Begin.After(rep.End) || rep.Policy.Domain == "" || rep.Policy.Pct < 0 || rep.Policy.Pct > 100 {
		t.Fatalf("%+v", rep)
	}
	if _, err := rep.End.MarshalJSON(); err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Records {
		if r.Count < 0 || r.SourceIP == "" {
			t.Fatalf("%+v", r)
		}
	}
}

var fixtures = []string{"google.xml", "microsoft.xml", "yahoo.xml", "zoho.xml", "dmarc2.xml"}

func FuzzParse(f *testing.F) {
	for _, name := range fixtures {
		f.Add(fixture(f, name))
	}
	f.Add(gz(f, "", fixture(f, "yahoo.xml")))
	f.Add(zipped(f, entry{"r.xml", fixture(f, "zoho.xml")}))
	f.Add([]byte("<?xml version=\"1.0\" encoding=\"latin1\"?><feedback>\xe9</feedback>"))
	f.Add([]byte("<!DOCTYPE feedback><feedback/>"))
	opt := &dmarc.Options{MaxXMLBytes: 1 << 20, MaxRecords: 100}
	f.Fuzz(func(t *testing.T, in []byte) {
		rep, err := dmarc.Parse(in, opt)
		check(t, rep, err)
	})
}

func FuzzParseMessage(f *testing.F) {
	doc := fixture(f, "yahoo.xml")
	f.Add(single(part("application/zip", "r.zip", zipped(f, entry{"r.xml", doc}))))
	f.Add(mixed(part("application/gzip", "", gz(f, "", doc))))
	f.Add([]byte(head + "Content-Type: text/xml\r\n\r\n" + string(doc)))
	opt := &dmarc.Options{Mime: &mime.Options{MaxSize: 1 << 20, MaxDepth: 8, MaxParts: 100}, MaxXMLBytes: 1 << 20, MaxRecords: 100}
	f.Fuzz(func(t *testing.T, in []byte) {
		rep, err := dmarc.ParseMessage(in, opt)
		check(t, rep, err)
	})
}

func BenchmarkParse(b *testing.B) {
	var rows strings.Builder
	for i := range 1000 {
		rows.WriteString(row(fmt.Sprintf("192.0.2.%d", i%256), "1"))
	}
	doc := []byte(document("", dates, "", rows.String()))
	b.Run("1000 records", func(b *testing.B) { benchmark(b, doc, len(doc)) })
	google := fixture(b, "google.xml")
	b.Run("gzip", func(b *testing.B) { benchmark(b, gz(b, "", google), len(google)) })
}

func benchmark(b *testing.B, in []byte, size int) {
	b.ReportAllocs()
	b.SetBytes(int64(size))
	for b.Loop() {
		if _, err := dmarc.Parse(in, nil); err != nil {
			b.Fatal(err)
		}
	}
}
