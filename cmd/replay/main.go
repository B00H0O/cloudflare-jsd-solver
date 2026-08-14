// replay: inject a cf_clearance and GET to test if it's accepted.
// go run ./cmd/replay <url> <cf_clearance> [profile]
package main

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: replay <url> <cf_clearance> [profile]")
		os.Exit(1)
	}
	target := os.Args[1]
	clearance := os.Args[2]
	profile := "chrome_133"
	if len(os.Args) > 3 {
		profile = os.Args[3]
	}

	client, err := solver.BuildClient(solver.ClientConfig{Profile: profile})
	if err != nil {
		panic(err)
	}
	u, _ := url.Parse(target)

	client.SetCookies(u, []*http.Cookie{{Name: "cf_clearance", Value: clearance, Path: "/", Domain: u.Hostname()}})

	req, _ := http.NewRequest("GET", target, nil)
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
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("request error:", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	lb := strings.ToLower(string(body))
	verdict := "clean 2xx"
	switch {
	case resp.Header.Get("cf-mitigated") == "challenge" || strings.Contains(lb, "just a moment"):
		verdict = "MANAGED challenge (rejected)"
	case strings.Contains(string(body), "__CF$cv$params"):
		verdict = "JSD sensor (passive)"
	case resp.StatusCode == 403:
		verdict = "403 (rejected)"
	}
	fmt.Printf("profile=%s  status=%d  cf-mitigated=%q  -> %s\n", profile, resp.StatusCode, resp.Header.Get("cf-mitigated"), verdict)
}
