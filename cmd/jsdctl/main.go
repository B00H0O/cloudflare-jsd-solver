// jsdctl: CLI for the Cloudflare JSD solver.
//
//	jsdctl solve <url> [url...]                 solve and print cf_clearance
//	jsdctl probe [url...]                        classify challenge + deobf + solve a list
//	jsdctl fetch <url>                           dump live page + JSD script to disk
//	jsdctl deobf <script.js> [out.js]            deobfuscate a script, print intermediates
//	jsdctl loadtest -url <u> -c N [-n M | -d S]  measure throughput
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/t14raptor/go-fast/parser"

	"github.com/fxnatic/jsd-solver-go/solver"
	"github.com/fxnatic/jsd-solver-go/visitors"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "solve":
		cmdSolve(os.Args[2:])
	case "probe":
		cmdProbe(os.Args[2:])
	case "fetch":
		cmdFetch(os.Args[2:])
	case "deobf":
		cmdDeobf(os.Args[2:])
	case "loadtest":
		cmdLoadtest(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`jsdctl: Cloudflare JSD solver CLI

  jsdctl solve <url> [url...]                 solve and print cf_clearance
  jsdctl probe [url...]                       classify challenge + deobf + solve a list
  jsdctl fetch <url>                          dump live page + JSD script to disk
  jsdctl deobf <script.js> [out.js]           deobfuscate a script, print intermediates
  jsdctl loadtest -url <u> -c N [-n M | -d S] measure throughput (-proxies file to rotate)`)
}

// ----- solve -----

func cmdSolve(args []string) {
	if len(args) == 0 {
		fmt.Println("usage: jsdctl solve <url> [url...]")
		os.Exit(1)
	}
	for _, target := range args {
		start := time.Now()
		s, err := solver.NewSolver(target, false)
		if err != nil {
			fmt.Printf("[FAIL] %-40s create: %v\n", target, err)
			continue
		}
		res, err := s.Solve()
		dur := time.Since(start).Round(time.Millisecond)
		if err != nil {
			fmt.Printf("[FAIL]        %-40s %v  (%s)\n", target, err, dur)
			continue
		}
		clip := res.CfClearance
		status := "NO-CLEARANCE"
		if clip != "" {
			status = "OK"
			if len(clip) > 32 {
				clip = clip[:32] + "..."
			}
		}
		fmt.Printf("[%-12s] %-40s http=%d  %s  cf_clearance=%s\n", status, target, res.StatusCode, dur, clip)
	}
}

// ----- probe -----

var defaultSites = []string{
	"https://www.flytap.com/en-us",
	"https://www.solebox.com",
	"https://nowsecure.nl",
	"https://www.crunchbase.com",
	"https://www.indeed.com",
	"https://www.udemy.com",
	"https://www.ssense.com",
	"https://www.sahibinden.com",
}

func cmdProbe(args []string) {
	sites := defaultSites
	if len(args) > 0 {
		sites = args
	}
	fmt.Printf("%-30s | %-6s | %-7s | %-20s | %s\n", "site", "page", "class", "deobf", "solve")
	fmt.Println(strings.Repeat("-", 100))
	var nJSD, nSolved, nDeobOK, nDeobFail int
	for _, site := range sites {
		r := probe(site)
		fmt.Printf("%-30s | %-6s | %-7s | %-20s | %s\n", hostOf(site), r.page, r.class, r.deobf, r.solve)
		if r.class == "JSD" {
			nJSD++
		}
		if r.solved {
			nSolved++
		}
		switch r.deobState {
		case 1:
			nDeobOK++
		case -1:
			nDeobFail++
		}
	}
	fmt.Println(strings.Repeat("-", 100))
	fmt.Printf("JSD sites: %d | solved: %d | deobf ok: %d | deobf FAIL: %d\n", nJSD, nSolved, nDeobOK, nDeobFail)
}

type probeResult struct {
	page, class, deobf, solve string
	deobState                 int // 1 ok, -1 fail, 0 n/a
	solved                    bool
}

func probe(site string) probeResult {
	r := probeResult{class: "?", deobf: "-", solve: "-"}
	client, err := solver.BuildClient(solver.ClientConfig{})
	if err != nil {
		r.solve = "client err"
		return r
	}

	body, status, hdr := get(client, site, pageHeaders())
	r.page = fmt.Sprintf("%d", status)
	switch {
	case strings.Contains(body, "__CF$cv$params"):
		r.class = "JSD"
	case strings.Contains(body, "cType: 'managed'") || strings.Contains(body, "/orchestrate/") ||
		strings.Contains(body, "Just a moment") || hdr.Get("cf-mitigated") == "challenge":
		r.class = "MANAGED"
	case strings.Contains(body, "turnstile"):
		r.class = "TURNSTILE"
	case strings.EqualFold(hdr.Get("server"), "cloudflare"):
		r.class = "CF-none"
	default:
		r.class = "no-CF"
	}

	r.deobf, r.deobState = checkDeobf(client, site)

	if r.class == "JSD" {
		start := time.Now()
		s, _ := solver.NewSolverWithClient(client, site, false)
		res, e := s.Solve()
		dur := time.Since(start).Round(time.Millisecond)
		switch {
		case e != nil:
			r.solve = fmt.Sprintf("FAIL %s (%s)", short(e.Error(), 28), dur)
		case res.CfClearance != "":
			r.solved = true
			r.solve = fmt.Sprintf("OK %s", dur)
		default:
			r.solve = fmt.Sprintf("no-clearance http=%d (%s)", res.StatusCode, dur)
		}
	}
	return r
}

func checkDeobf(client interface {
	Do(*http.Request) (*http.Response, error)
}, site string) (string, int) {
	scriptURL := originOf(site) + "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
	body, status, _ := get(client, scriptURL, scriptHeaders())
	if status != 200 || !strings.Contains(body, "function") || len(body) < 2000 {
		return fmt.Sprintf("script %d/%db", status, len(body)), 0
	}
	prog, err := parser.ParseFile(body)
	if err != nil {
		return "parse-err", -1
	}
	res, err := visitors.DeobfuscateCf(prog)
	if err != nil {
		return "FAIL: " + short(err.Error(), 14), -1
	}
	return fmt.Sprintf("ok alpha=%d", len(res.LZAlphabet)), 1
}

// ----- fetch -----

func cmdFetch(args []string) {
	if len(args) == 0 {
		fmt.Println("usage: jsdctl fetch <url>")
		os.Exit(1)
	}
	target := strings.TrimSuffix(args[0], "/")
	client, err := solver.BuildClient(solver.ClientConfig{})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	body, status, hdr := get(client, target, pageHeaders())
	fmt.Printf("PAGE status=%d  cf-mitigated=%q  server=%q  len=%d\n",
		status, hdr.Get("cf-mitigated"), hdr.Get("server"), len(body))
	fmt.Printf("has __CF$cv$params: %v\n", strings.Contains(body, "__CF$cv$params"))
	if m := regexp.MustCompile(`__CF\$cv\$params\s*=\s*\{[^}]+\}`).FindString(body); m != "" {
		fmt.Printf("PARAMS: %s\n", m)
	}
	os.WriteFile("debug_page.html", []byte(body), 0644)

	scriptURL := originOf(target) + "/cdn-cgi/challenge-platform/scripts/jsd/main.js"
	sbody, sstatus, shdr := get(client, scriptURL, scriptHeaders())
	fmt.Printf("SCRIPT status=%d  content-type=%q  len=%d\n", sstatus, shdr.Get("content-type"), len(sbody))
	os.WriteFile("debug_script.js", []byte(sbody), 0644)
	fmt.Println("wrote debug_page.html and debug_script.js")
}

// ----- deobf -----

func cmdDeobf(args []string) {
	if len(args) == 0 {
		fmt.Println("usage: jsdctl deobf <script.js> [out.js]")
		os.Exit(1)
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	report, deob, derr := visitors.DebugReport(string(data))
	fmt.Print(report)
	if len(args) > 1 && deob != "" {
		os.WriteFile(args[1], []byte(deob), 0644)
		fmt.Printf("wrote %s (%d bytes, deob err=%v)\n", args[1], len(deob), derr)
	}
}

// ----- loadtest -----

func cmdLoadtest(args []string) {
	fs := flag.NewFlagSet("loadtest", flag.ExitOnError)
	urlFlag := fs.String("url", "", "target URL")
	conc := fs.Int("c", 20, "concurrency (workers in flight)")
	count := fs.Int("n", 100, "total solves (ignored if -d > 0)")
	dur := fs.Int("d", 0, "run for N seconds instead of -n")
	proxy := fs.String("proxy", "", "single proxy (host:port:user:pass or URL)")
	proxiesF := fs.String("proxies", "", "file with one proxy per line (rotated)")
	profile := fs.String("profile", "chrome_133", "tls-client profile")
	timeout := fs.Int("timeout", 30, "per-solve timeout (seconds)")
	fs.Parse(args)

	if *urlFlag == "" {
		fmt.Println("usage: jsdctl loadtest -url <url> [-c N] [-n N | -d secs] [-proxy p | -proxies file]")
		os.Exit(1)
	}

	proxies := loadProxies(*proxy, *proxiesF)
	if len(proxies) == 0 {
		fmt.Println("WARNING: no proxies, single IP; Cloudflare will rate-limit. Pass -proxies for real numbers.")
	} else {
		fmt.Printf("proxies: %d (rotated)\n", len(proxies))
	}
	fmt.Printf("target=%s  concurrency=%d  %s  profile=%s\n", *urlFlag, *conc, modeLabel(*count, *dur), *profile)
	fmt.Println(strings.Repeat("-", 60))

	var (
		ok, fail  atomic.Int64
		issued    atomic.Int64
		proxyIdx  atomic.Int64
		latMu     sync.Mutex
		latencies []time.Duration
		errMu     sync.Mutex
		errCounts = map[string]int{}
	)
	pickProxy := func() string {
		if len(proxies) == 0 {
			return ""
		}
		return proxies[int(proxyIdx.Add(1)-1)%len(proxies)]
	}
	deadline := time.Time{}
	if *dur > 0 {
		deadline = time.Now().Add(time.Duration(*dur) * time.Second)
	}
	more := func() bool {
		if *dur > 0 {
			return time.Now().Before(deadline)
		}
		return issued.Add(1) <= int64(*count)
	}

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for more() {
				d, success, errMsg := solveOnce(*urlFlag, pickProxy(), *profile, *timeout)
				latMu.Lock()
				latencies = append(latencies, d)
				latMu.Unlock()
				if success {
					ok.Add(1)
				} else {
					fail.Add(1)
					errMu.Lock()
					errCounts[short(errMsg, 70)]++
					errMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	total := ok.Load() + fail.Load()
	fmt.Printf("done in %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("total=%d  ok=%d  fail=%d  success=%.1f%%\n", total, ok.Load(), fail.Load(), pct(ok.Load(), total))
	if elapsed.Seconds() > 0 {
		rps := float64(total) / elapsed.Seconds()
		okps := float64(ok.Load()) / elapsed.Seconds()
		fmt.Printf("throughput: %.1f solves/sec (%.0f/min) | ok: %.1f/sec (%.0f/min)\n", rps, rps*60, okps, okps*60)
	}
	printLatency(latencies)
	if fail.Load() > 0 {
		fmt.Println("errors:")
		type kv struct {
			k string
			v int
		}
		var es []kv
		for k, v := range errCounts {
			es = append(es, kv{k, v})
		}
		sort.Slice(es, func(i, j int) bool { return es[i].v > es[j].v })
		for i, e := range es {
			if i >= 6 {
				break
			}
			fmt.Printf("  %4d  %s\n", e.v, e.k)
		}
	}
}

func solveOnce(target, proxy, profile string, timeout int) (time.Duration, bool, string) {
	t0 := time.Now()
	client, err := solver.BuildClient(solver.ClientConfig{Proxy: proxy, Profile: profile, TimeoutSeconds: timeout})
	if err != nil {
		return time.Since(t0), false, err.Error()
	}
	s, err := solver.NewSolverWithClient(client, target, false)
	if err != nil {
		return time.Since(t0), false, err.Error()
	}
	res, err := s.Solve()
	d := time.Since(t0)
	if err != nil {
		return d, false, err.Error()
	}
	if res.CfClearance == "" {
		return d, false, fmt.Sprintf("no cf_clearance (status %d)", res.StatusCode)
	}
	return d, true, ""
}

// ----- shared helpers -----

func get(client interface {
	Do(*http.Request) (*http.Response, error)
}, target string, header http.Header) (string, int, http.Header) {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return "", 0, http.Header{}
	}
	req.Header = header
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, http.Header{}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	return string(b), resp.StatusCode, resp.Header
}

func pageHeaders() http.Header {
	return http.Header{
		"sec-ch-ua":                 {`"Google Chrome";v="143", "Chromium";v="143", "Not A(Brand";v="24"`},
		"sec-ch-ua-mobile":          {"?0"},
		"sec-ch-ua-platform":        {`"Windows"`},
		"upgrade-insecure-requests": {"1"},
		"user-agent":                {solver.UserAgent},
		"accept":                    {"text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
		"sec-fetch-site":            {"none"},
		"sec-fetch-mode":            {"navigate"},
		"sec-fetch-user":            {"?1"},
		"sec-fetch-dest":            {"document"},
		"accept-encoding":           {"gzip, deflate, br, zstd"},
		"accept-language":           {"en-US,en;q=0.9"},
	}
}

func scriptHeaders() http.Header {
	return http.Header{
		"user-agent":      {solver.UserAgent},
		"accept":          {"*/*"},
		"sec-fetch-dest":  {"script"},
		"accept-encoding": {"gzip, deflate, br, zstd"},
	}
}

func loadProxies(single, file string) []string {
	var out []string
	if s := strings.TrimSpace(single); s != "" {
		out = append(out, normalizeProxy(s))
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			fmt.Printf("proxies file: %v\n", err)
			return out
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, normalizeProxy(line))
		}
	}
	return out
}

func normalizeProxy(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "://") {
		return s
	}
	if strings.Contains(s, "@") {
		return "http://" + s
	}
	parts := strings.Split(s, ":")
	switch {
	case len(parts) == 2:
		return "http://" + s
	case len(parts) >= 4:
		u := &url.URL{Scheme: "http", Host: parts[0] + ":" + parts[1], User: url.UserPassword(parts[2], strings.Join(parts[3:], ":"))}
		return u.String()
	default:
		return s
	}
}

func printLatency(lat []time.Duration) {
	if len(lat) == 0 {
		return
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	var sum time.Duration
	for _, d := range lat {
		sum += d
	}
	p := func(q float64) time.Duration { return lat[int(q*float64(len(lat)-1))] }
	fmt.Printf("latency: avg=%s p50=%s p95=%s p99=%s min=%s max=%s\n",
		(sum / time.Duration(len(lat))).Round(time.Millisecond),
		p(0.50).Round(time.Millisecond), p(0.95).Round(time.Millisecond),
		p(0.99).Round(time.Millisecond), lat[0].Round(time.Millisecond), lat[len(lat)-1].Round(time.Millisecond))
}

func originOf(raw string) string {
	u, _ := url.Parse(raw)
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return u.String()
}

func hostOf(raw string) string {
	u, _ := url.Parse(raw)
	if u == nil {
		return raw
	}
	return u.Host
}

func modeLabel(count, dur int) string {
	if dur > 0 {
		return fmt.Sprintf("duration=%ds", dur)
	}
	return fmt.Sprintf("count=%d", count)
}

func pct(n, total int64) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

func short(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		return s[:max]
	}
	return s
}
