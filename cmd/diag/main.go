// diag: warm GET, solve, replay GET, show headers + body snippet.
// go run ./cmd/diag <url> [profile] [proxy]
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

func dumpResp(tag string, body string, status int, hdr http.Header) {
	fmt.Printf("--- %s ---\n", tag)
	fmt.Printf("  status=%d\n", status)
	for _, k := range []string{"cf-mitigated", "cf-ray", "server", "cf-cache-status", "content-type", "content-length"} {
		if v := hdr.Get(k); v != "" {
			fmt.Printf("  %s: %s\n", k, v)
		}
	}
	for _, sc := range hdr["Set-Cookie"] {
		name := sc
		if i := strings.Index(sc, "="); i > 0 {
			name = sc[:i]
		}
		fmt.Printf("  set-cookie: %s\n", name)
	}
	fmt.Printf("  sensor(__CF$cv$params)=%v  len=%d\n", strings.Contains(body, "__CF$cv$params"), len(body))
	snip := body
	if len(snip) > 700 {
		snip = snip[:700]
	}
	snip = strings.ReplaceAll(snip, "\n", " ")
	fmt.Printf("  body[:700]: %s\n", snip)
}

func get(c interface {
	Do(*http.Request) (*http.Response, error)
}, u string) (string, int, http.Header) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header = solver.NavHeaders()
	resp, err := c.Do(req)
	if err != nil {
		return "err: " + err.Error(), 0, http.Header{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return string(body), resp.StatusCode, resp.Header
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: diag <url> [profile] [proxy]")
		os.Exit(1)
	}
	target := os.Args[1]
	cfg := solver.ClientConfig{}
	if len(os.Args) > 2 {
		cfg.Profile = os.Args[2]
	}
	if len(os.Args) > 3 {
		cfg.Proxy = os.Args[3]
	}
	client, err := solver.BuildClient(cfg)
	if err != nil {
		fmt.Println("client:", err)
		os.Exit(1)
	}
	fmt.Printf("=== %s (profile=%s) ===\n", target, cfg.Profile)

	b1, s1, h1 := get(client, target)
	dumpResp("WARM GET", b1, s1, h1)

	sv, err := solver.NewSolverWithClient(client, target, false)
	if err != nil {
		fmt.Println("solver init:", err)
		os.Exit(1)
	}
	res, err := sv.Solve()
	if err != nil {
		fmt.Printf("SOLVE FAILED: %v\n", err)
		os.Exit(0)
	}
	clip := res.CfClearance
	if len(clip) > 20 {
		clip = clip[:20] + "..."
	}
	fmt.Printf("SOLVE: http=%d cf_clearance=%q\n", res.StatusCode, clip)

	b2, s2, h2 := get(client, target)
	dumpResp("REPLAY GET", b2, s2, h2)
}
