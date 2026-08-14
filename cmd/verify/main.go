// verify: solve then replay-GET with the same client to prove the clearance is accepted.
// go run ./cmd/verify <url> [profile] [proxy]
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: verify <url> [profile] [proxy]")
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
	s, err := solver.NewSolverWithClient(client, target, false)
	if err != nil {
		fmt.Println("solver:", err)
		os.Exit(1)
	}

	res, err := s.Solve()
	if err != nil {
		fmt.Println("SOLVE FAILED:", err)
		os.Exit(1)
	}
	fmt.Printf("solve: http=%d  cf_clearance=%q\n", res.StatusCode, res.CfClearance)
	if res.CfClearance == "" {
		fmt.Println("VERDICT: no cf_clearance minted -> FAIL")
		os.Exit(1)
	}

	body, status, hdr := get(client, target)
	lb := strings.ToLower(body)
	hasSensor := strings.Contains(body, "__CF$cv$params")
	managed := hdr.Get("cf-mitigated") == "challenge" || strings.Contains(lb, "just a moment")

	fmt.Printf("replay(same client): http=%d  cf-mitigated=%q  jsd-sensor=%v  len=%d\n",
		status, hdr.Get("cf-mitigated"), hasSensor, len(body))

	switch {
	case status == 403 || managed:
		fmt.Println("VERDICT: clearance REJECTED (challenge/403) -> FAIL")
		os.Exit(1)
	case status >= 200 && status < 300 && !hasSensor:
		fmt.Println("VERDICT: clearance ACCEPTED - clean protected page returned -> SUCCESS")
	case status >= 200 && status < 300 && hasSensor:
		fmt.Println("VERDICT: 2xx but JSD sensor still present (re-challenged) -> clearance NOT accepted")
		os.Exit(1)
	default:
		fmt.Printf("VERDICT: inconclusive (status %d)\n", status)
		os.Exit(1)
	}
}

func get(c interface {
	Do(*http.Request) (*http.Response, error)
}, u string) (string, int, http.Header) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header = http.Header{
		"sec-ch-ua":                 {`"Chromium";v="148", "Google Chrome";v="148", "Not/A)Brand";v="99"`},
		"sec-ch-ua-mobile":          {"?0"},
		"sec-ch-ua-platform":        {`"Windows"`},
		"upgrade-insecure-requests": {"1"},
		"user-agent":                {solver.UserAgent},
		"accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		"sec-fetch-site":            {"none"},
		"sec-fetch-mode":            {"navigate"},
		"sec-fetch-dest":            {"document"},
		"accept-language":           {"en-US,en;q=0.9"},
		"accept-encoding":           {"gzip, deflate, br"},
	}
	resp, err := c.Do(req)
	if err != nil {
		return "err: " + err.Error(), 0, http.Header{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return string(body), resp.StatusCode, resp.Header
}
