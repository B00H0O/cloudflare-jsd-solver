// logintest: solve then GET with/without clearance to isolate 403 cause.
package main

import (
	"fmt"
	"io"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

func main() {
	sites := []string{"https://app.zenrows.com/login", "https://www.gaintplay.com", "https://chaturbate.com"}
	for _, site := range sites {
		fmt.Println(strings.Repeat("=", 70))
		fmt.Println(site)

		ctrl, _ := solver.BuildClient(solver.ClientConfig{})
		var seq []string
		for i := 0; i < 4; i++ {
			_, st, h := get(ctrl, site)
			seq = append(seq, fmt.Sprintf("%d%s", st, tag(st, h)))
		}
		fmt.Printf("  control 4x no-solve GET : %s\n", strings.Join(seq, " -> "))

		c, _ := solver.BuildClient(solver.ClientConfig{})
		s, _ := solver.NewSolverWithClient(c, site, false)
		res, err := s.Solve()
		if err != nil {
			fmt.Printf("  solve ERROR: %v\n", err)
			continue
		}
		time.Sleep(6 * time.Second)
		_, st, h := get(c, site)
		fmt.Printf("  solve + 6s + 1 GET      : %d%s   (cf_clearance=%v)\n", st, tag(st, h), res.CfClearance != "")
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
		return "err", 0, http.Header{}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return string(body), resp.StatusCode, resp.Header
}

func tag(status int, h http.Header) string {
	if h.Get("cf-mitigated") == "challenge" {
		return "(managed)"
	}
	if status == 403 {
		return "(403cf)"
	}
	return ""
}
