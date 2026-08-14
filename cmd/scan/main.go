// scan: classify what CF product each URL serves.
// go run ./cmd/scan <proxy> <url1> <url2> ...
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
	if len(os.Args) < 3 {
		fmt.Println("usage: scan <proxy> <url...>")
		os.Exit(1)
	}
	proxy := os.Args[1]
	for _, u := range os.Args[2:] {
		client, err := solver.BuildClient(solver.ClientConfig{Proxy: proxy, Profile: "chrome_146"})
		if err != nil {
			fmt.Println(u, "client err", err)
			continue
		}
		req, _ := http.NewRequest("GET", u, nil)
		req.Header = http.Header{
			"sec-ch-ua":                 {solver.SecChUa},
			"sec-ch-ua-mobile":          {"?0"},
			"sec-ch-ua-platform":        {`"Windows"`},
			"upgrade-insecure-requests": {"1"},
			"user-agent":                {solver.UserAgent},
			"accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
			"sec-fetch-site":            {"none"},
			"sec-fetch-mode":            {"navigate"},
			"sec-fetch-user":            {"?1"},
			"sec-fetch-dest":            {"document"},
			"accept-language":           {"en-US,en;q=0.9"},
			"accept-encoding":           {"gzip, deflate, br, zstd"},
			http.HeaderOrderKey: {"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests",
				"user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user", "sec-fetch-dest",
				"accept-encoding", "accept-language", "cookie"},
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("%-32s ERR %v\n", u, err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		b := string(body)
		lb := strings.ToLower(b)
		jsd := strings.Contains(b, "__CF$cv$params")
		managed := resp.Header.Get("cf-mitigated") == "challenge" || strings.Contains(lb, "just a moment")
		datadome := strings.Contains(lb, "captcha-delivery.com") || strings.Contains(lb, "geo.captcha")
		ts := strings.Contains(lb, "challenges.cloudflare.com/turnstile")
		verdict := "OPEN/other"
		switch {
		case managed:
			verdict = "MANAGED"
		case jsd && !managed:
			verdict = "JSD"
		case datadome:
			verdict = "DATADOME"
		}
		fmt.Printf("%-34s http=%-3d mit=%-9q jsd=%-5v dd=%-5v ts=%-5v len=%-7d -> %s\n",
			u, resp.StatusCode, resp.Header.Get("cf-mitigated"), jsd, datadome, ts, len(b), verdict)
	}
}
