package disposable

import (
	"bufio"
	_ "embed"
	"strings"
	"sync"

	"github.com/hyz-is/arandu-mail/internal/puny"
)

//go:embed domains.txt
var embedded string

// builtin is the embedded list as a set. It is built on first use, so merely
// importing the package costs nothing.
var builtin = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{}, strings.Count(embedded, "\n"))
	for _, domain := range lines(embedded) {
		set[domain] = struct{}{}
	}
	return set
})

// Info says where the embedded list came from.
type Info struct {
	// Repository is the project the list comes from.
	Repository string
	// Commit is the commit of that project the list was taken at.
	Commit string
	// CommitDate is the date of that commit, as YYYY-MM-DD.
	CommitDate string
	// Licence is the licence of the list.
	Licence string
	// Domains is how many domains the list holds.
	Domains int
}

// Source returns where the embedded list came from and how many domains it
// holds.
func Source() Info {
	info := Info{Domains: len(builtin())}
	scanner := bufio.NewScanner(strings.NewReader(embedded))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "#") {
			break
		}
		key, value, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "#")), ": ")
		if !ok {
			continue
		}
		switch key {
		case "Repository":
			info.Repository = value
		case "Commit":
			info.Commit = value
		case "Commit date":
			info.CommitDate = value
		case "Licence":
			info.Licence = value
		}
	}
	return info
}

// Domain reports whether the domain, or any parent domain of it, is on the
// embedded list. It is case-insensitive, ignores a trailing dot and reads an
// internationalized name in either form. A value that is not a domain name is
// not disposable.
func Domain(domain string) bool {
	return defaultChecker.Domain(domain)
}

// Address reports whether the domain of an e-mail address is on the embedded
// list. The domain is what follows the last "@"; surrounding spaces and angle
// brackets are ignored. A value without a domain is not disposable.
func Address(email string) bool {
	return defaultChecker.Address(email)
}

// Options changes what a Checker refuses.
type Options struct {
	// Block adds domains the application refuses on top of the embedded list.
	// Each also covers its subdomains.
	Block []string
	// Allow lists domains that are never refused, even when the embedded list
	// or Block names them. Each also covers its subdomains.
	Allow []string
}

// Checker is the embedded list plus the extras of one application.
type Checker struct {
	block map[string]struct{}
	allow map[string]struct{}
}

// defaultChecker is the Checker with the embedded list and nothing else. It is
// what Domain and Address use.
var defaultChecker = &Checker{}

// New returns a Checker with the embedded list and the options. A blank entry
// is ignored; an entry that is not a domain name is an error of the caller, so
// it is skipped rather than guessed at.
func New(options Options) *Checker {
	return &Checker{block: set(options.Block), allow: set(options.Allow)}
}

// Domain is the package function Domain with this checker's extras.
func (c *Checker) Domain(domain string) bool {
	name, ok := normalize(domain)
	if !ok {
		return false
	}
	list := builtin()
	blocked := false
	for rest := name; ; {
		if _, allowed := c.allow[rest]; allowed {
			return false
		}
		if !blocked {
			_, inList := list[rest]
			_, inExtra := c.block[rest]
			blocked = inList || inExtra
		}
		_, parent, more := strings.Cut(rest, ".")
		if !more {
			return blocked
		}
		rest = parent
	}
}

// Address is the package function Address with this checker's extras.
func (c *Checker) Address(email string) bool {
	email = strings.Trim(strings.TrimSpace(email), "<>")
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	return c.Domain(email[at+1:])
}

// set normalizes a list of domains into a lookup set.
func set(domains []string) map[string]struct{} {
	out := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		if name, ok := normalize(domain); ok {
			out[name] = struct{}{}
		}
	}
	return out
}

// normalize returns the lowercase ASCII form of a domain with no trailing dot,
// and false for a value that cannot be a domain name.
func normalize(domain string) (string, bool) {
	domain = strings.TrimSpace(domain)
	domain = strings.TrimRight(domain, ".")
	if domain == "" || strings.ContainsAny(domain, " \t\r\n@<>/\\:") || strings.Contains(domain, "..") ||
		strings.HasPrefix(domain, ".") {
		return "", false
	}
	if puny.IsASCII(domain) {
		return strings.ToLower(domain), true
	}
	ascii, err := puny.ToASCII(domain)
	if err != nil {
		return "", false
	}
	return ascii, true
}

// lines returns the domains of a list file: one per line, blank lines and
// lines that start with "#" skipped.
func lines(text string) []string {
	var out []string
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
