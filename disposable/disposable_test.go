package disposable_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/hyz-is/arandu-mail/disposable"
	"github.com/hyz-is/arandu-mail/internal/puny"
)

func TestDomain(t *testing.T) {
	cases := []struct {
		domain string
		want   bool
	}{
		{"mailinator.com", true},
		{"MAILINATOR.COM", true},
		{" mailinator.com. ", true},
		{"inbox.mailinator.com", true},
		{"a.b.c.mailinator.com", true},
		{"xmailinator.example", false},
		{"mailinator.com.br", false},
		{"gmail.com", false},
		{"outlook.com", false},
		{"alpr.sh", false},
		{"com", false},
		{"", false},
		{".", false},
		{".mailinator.com", false},
		{"a..mailinator.com", false},
		{"mailinator.com@evil.example", false},
		{"not a domain", false},
	}
	for _, c := range cases {
		if got := disposable.Domain(c.domain); got != c.want {
			t.Errorf("Domain(%q) = %v, want %v", c.domain, got, c.want)
		}
	}
}

func TestAddress(t *testing.T) {
	cases := []struct {
		email string
		want  bool
	}{
		{"someone@mailinator.com", true},
		{"Someone@Mailinator.COM", true},
		{" <someone@mailinator.com> ", true},
		{"a+tag@sub.mailinator.com", true},
		{`"odd@name"@mailinator.com`, true},
		{"someone@gmail.com", false},
		{"someone@mailinator.com.br", false},
		{"mailinator.com", false},
		{"someone@", false},
		{"", false},
	}
	for _, c := range cases {
		if got := disposable.Address(c.email); got != c.want {
			t.Errorf("Address(%q) = %v, want %v", c.email, got, c.want)
		}
	}
}

func TestInternationalizedDomains(t *testing.T) {
	checker := disposable.New(disposable.Options{Block: []string{"bücher-wegwerf.example"}})
	for _, domain := range []string{"bücher-wegwerf.example", "BÜCHER-WEGWERF.example", "sub.bücher-wegwerf.example"} {
		if !checker.Domain(domain) {
			t.Errorf("Domain(%q) = false, want true", domain)
		}
	}
	if checker.Domain("bücher.example") {
		t.Error("an unrelated internationalized domain was refused")
	}
}

func TestCheckerExtras(t *testing.T) {
	checker := disposable.New(disposable.Options{
		Block: []string{"Keemail.ME", "", "not a domain"},
		Allow: []string{"ok.mailinator.com"},
	})
	cases := []struct {
		email string
		want  bool
	}{
		{"x@keemail.me", true},
		{"x@sub.keemail.me", true},
		{"x@mailinator.com", true},
		{"x@ok.mailinator.com", false},
		{"x@deep.ok.mailinator.com", false},
		{"x@other.mailinator.com", true},
		{"x@gmail.com", false},
	}
	for _, c := range cases {
		if got := checker.Address(c.email); got != c.want {
			t.Errorf("Address(%q) = %v, want %v", c.email, got, c.want)
		}
	}
	if disposable.Domain("keemail.me") {
		t.Error("the extras of one Checker leaked into the package default")
	}
}

func TestAllowWinsOverTheListAndTheExtras(t *testing.T) {
	checker := disposable.New(disposable.Options{
		Block: []string{"corp.example"},
		Allow: []string{"corp.example", "mailinator.com"},
	})
	for _, domain := range []string{"corp.example", "a.corp.example", "mailinator.com", "a.mailinator.com"} {
		if checker.Domain(domain) {
			t.Errorf("Domain(%q) = true, want the allow entry to win", domain)
		}
	}
}

func TestSource(t *testing.T) {
	info := disposable.Source()
	if info.Repository != "https://github.com/disposable-email-domains/disposable-email-domains" {
		t.Errorf("Repository = %q", info.Repository)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(info.Commit) {
		t.Errorf("Commit = %q", info.Commit)
	}
	if !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(info.CommitDate) {
		t.Errorf("CommitDate = %q", info.CommitDate)
	}
	if !strings.HasPrefix(info.Licence, "CC0") {
		t.Errorf("Licence = %q", info.Licence)
	}
	if info.Domains < 5000 {
		t.Errorf("Domains = %d, want a list of thousands", info.Domains)
	}
}

// TestTheEmbeddedListIsClean keeps a bad refresh out: every line is a
// lowercase ASCII domain with at least one dot, none twice, and nothing a
// person would want to sign up with.
func TestTheEmbeddedListIsClean(t *testing.T) {
	raw, err := os.ReadFile("domains.txt")
	if err != nil {
		t.Fatal(err)
	}
	valid := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	seen := map[string]bool{}
	for number, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !valid.MatchString(line) {
			t.Fatalf("line %d is not a domain name: %q", number+1, line)
		}
		if seen[line] {
			t.Errorf("line %d repeats %q", number+1, line)
		}
		seen[line] = true
	}
	for _, free := range []string{"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
		"icloud.com", "me.com", "proton.me", "protonmail.com", "hyz.is", "uol.com.br", "bol.com.br", "terra.com.br",
		"globo.com", "ig.com.br"} {
		if seen[free] {
			t.Errorf("the list holds %q, a permanent mailbox provider", free)
		}
	}
	if len(seen) != disposable.Source().Domains {
		t.Errorf("Source().Domains = %d, the file holds %d", disposable.Source().Domains, len(seen))
	}
}

func TestEveryEmbeddedDomainIsRecognized(t *testing.T) {
	raw, err := os.ReadFile("domains.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !disposable.Domain(line) || !disposable.Address("x@"+line) {
			t.Fatalf("%q is on the list and is not recognized", line)
		}
	}
}

func FuzzDomain(f *testing.F) {
	for _, seed := range []string{"mailinator.com", "A.B.mailinator.com.", "", ".", "..", "bücher.example", "xn--", "a@b", strings.Repeat("a.", 200)} {
		f.Add(seed)
	}
	checker := disposable.New(disposable.Options{Block: []string{"example.net"}, Allow: []string{"ok.example.net"}})
	f.Fuzz(func(t *testing.T, domain string) {
		// It must never panic, and a name must give the same answer whatever its case.
		got := checker.Domain(domain)
		if upper := checker.Domain(strings.ToUpper(domain)); got != upper && domain == strings.ToLower(domain) {
			// Case folding of non-ASCII letters may change an internationalized
			// name; ASCII names must agree.
			ascii := true
			for i := 0; i < len(domain); i++ {
				if domain[i] >= 0x80 {
					ascii = false
				}
			}
			if ascii {
				t.Errorf("Domain(%q) = %v, uppercase = %v", domain, got, upper)
			}
		}
		_ = checker.Address("x@" + domain)
	})
}

func BenchmarkDomainDisposable(b *testing.B) {
	disposable.Domain("mailinator.com") // build the set outside the timing
	b.ReportAllocs()
	for b.Loop() {
		disposable.Domain("inbox.mailinator.com")
	}
}

func BenchmarkAddressPermanent(b *testing.B) {
	disposable.Domain("mailinator.com")
	b.ReportAllocs()
	for b.Loop() {
		disposable.Address("Someone@Gmail.com")
	}
}

func TestPunycodeFormOfAnInternationalizedDomain(t *testing.T) {
	ascii, err := puny.ToASCII("bücher-wegwerf.example")
	if err != nil || !strings.HasPrefix(ascii, "xn--") {
		t.Fatalf("ToASCII = %q, %v", ascii, err)
	}
	checker := disposable.New(disposable.Options{Block: []string{"bücher-wegwerf.example"}})
	if !checker.Domain(ascii) || !checker.Address("x@"+ascii) {
		t.Errorf("the Punycode form %q of a blocked internationalized domain was accepted", ascii)
	}
}
