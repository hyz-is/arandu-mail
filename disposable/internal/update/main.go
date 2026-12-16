// Command update refreshes disposable/domains.txt from the
// disposable-email-domains project.
//
// Run it from the module root, review the diff, then follow the release steps
// of the mail-release skill:
//
//	go run ./disposable/internal/update
//	go run ./disposable/internal/update -ref <commit>   # pin a commit
//
// It writes the list with a header that records the commit and the date, which
// is what disposable.Source reads. It is a maintainer's tool, not part of the
// library an application imports.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	repository = "disposable-email-domains/disposable-email-domains"
	listFile   = "disposable_email_blocklist.conf"
	minimum    = 5000 // a list shorter than this is a broken download
)

var validDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func main() {
	out := flag.String("o", "disposable/domains.txt", "file to write")
	ref := flag.String("ref", "main", "commit, tag or branch of the upstream project")
	flag.Parse()

	if err := run(context.Background(), *out, *ref); err != nil {
		fmt.Fprintln(os.Stderr, "update:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, out, ref string) error {
	client := &http.Client{Timeout: 60 * time.Second}

	var commit struct {
		SHA    string `json:"sha"`
		Commit struct {
			Committer struct {
				Date string `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	body, err := get(ctx, client, "https://api.github.com/repos/"+repository+"/commits/"+ref)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, &commit); err != nil {
		return fmt.Errorf("reading the commit: %w", err)
	}
	if len(commit.SHA) != 40 || len(commit.Commit.Committer.Date) < 10 {
		return fmt.Errorf("the commit answer for %q is not what was expected", ref)
	}

	raw, err := get(ctx, client, "https://raw.githubusercontent.com/"+repository+"/"+commit.SHA+"/"+listFile)
	if err != nil {
		return err
	}

	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !validDomain.MatchString(line) {
			return fmt.Errorf("the list has a line that is not a domain name: %q", line)
		}
		seen[line] = true
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if len(seen) < minimum {
		return fmt.Errorf("the list has %d domains; expected at least %d, so the download is not trusted", len(seen), minimum)
	}
	domains := make([]string, 0, len(seen))
	for domain := range seen {
		domains = append(domains, domain)
	}
	sort.Strings(domains)

	var file strings.Builder
	fmt.Fprintf(&file, "# Disposable e-mail domains, one per line, lowercase. Do not edit by hand:\n")
	fmt.Fprintf(&file, "# run `go run ./disposable/internal/update` from the module root.\n")
	fmt.Fprintf(&file, "# Repository: https://github.com/%s\n", repository)
	fmt.Fprintf(&file, "# Commit: %s\n", commit.SHA)
	fmt.Fprintf(&file, "# Commit date: %s\n", commit.Commit.Committer.Date[:10])
	fmt.Fprintf(&file, "# Fetched: %s\n", time.Now().UTC().Format("2006-01-02"))
	fmt.Fprintf(&file, "# Licence: CC0 1.0 Universal\n")
	for _, domain := range domains {
		file.WriteString(domain)
		file.WriteByte('\n')
	}
	if err := os.WriteFile(out, []byte(file.String()), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d domains from %s (%s)\n", out, len(domains), commit.SHA[:12], commit.Commit.Committer.Date[:10])
	return nil
}

func get(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "arandu-mail-disposable-update")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, response.Status)
	}
	return io.ReadAll(io.LimitReader(response.Body, 16<<20))
}
