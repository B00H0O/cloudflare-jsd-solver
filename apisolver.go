// Cloudflare JSD Solver | Made by @B00H0 | t.me/HK407
package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

type SolveRequest struct {
	URL     string `json:"url"`
	Mode    string `json:"mode,omitempty"`    // full|clearance|cookies|headers|user_agent
	Proxy   string `json:"proxy,omitempty"`
	Profile string `json:"profile,omitempty"`
	Timeout int    `json:"timeout,omitempty"` // seconds (per-request override)
}

type SolveResult struct {
	Success        bool              `json:"success"`
	ElapsedMs      int64             `json:"elapsed"`
	StatusCode     int               `json:"status_code,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	CfClearance    string            `json:"cf_clearance,omitempty"`
	Cookies        map[string]string `json:"cookies,omitempty"`
	CookieHeader   string            `json:"cookie_header,omitempty"`
	Cookie         string            `json:"Cookie,omitempty"`
	AntiBotCookies []string          `json:"antibot_cookies,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	UserAgent      string            `json:"user_agent,omitempty"`
	Error          string            `json:"error,omitempty"`
}

func normalizeMode(m string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "", "full", "all":
		return "full", nil
	case "clearance", "cf_clearance", "cf-clearance", "token":
		return "clearance", nil
	case "cookies", "cookie":
		return "cookies", nil
	case "headers", "header":
		return "headers", nil
	case "user_agent", "useragent", "ua":
		return "user_agent", nil
	default:
		return "", fmt.Errorf("invalid mode %q (use full, clearance, cookies, headers, or user_agent)", m)
	}
}

func applyMode(out *SolveResult) {
	switch out.Mode {
	case "clearance":
		out.Cookies, out.CookieHeader, out.Cookie, out.AntiBotCookies, out.Headers = nil, "", "", nil, nil
	case "cookies":
		out.CfClearance, out.Headers = "", nil
	case "headers":
		out.CfClearance, out.Cookies, out.CookieHeader, out.Cookie, out.AntiBotCookies, out.UserAgent = "", nil, "", "", nil, ""
	case "user_agent":
		out.CfClearance, out.Cookies, out.CookieHeader, out.Cookie, out.AntiBotCookies, out.Headers = "", nil, "", "", nil, nil
	}
}

type apiConfig struct {
	timeout int
}

func failResult(out SolveResult, start time.Time, msg string) SolveResult {
	out.Success = false
	out.Error = msg
	out.ElapsedMs = time.Since(start).Milliseconds()
	return out
}

func runSolve(req SolveRequest, cfg apiConfig) SolveResult {
	start := time.Now()
	out := SolveResult{}

	mode, err := normalizeMode(req.Mode)
	if err != nil {
		return failResult(out, start, err.Error())
	}
	out.Mode = mode

	target := strings.TrimSpace(req.URL)
	if target == "" {
		return failResult(out, start, "missing url")
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return failResult(out, start, "invalid url")
	}

	proxy := normalizeProxyURL(strings.TrimSpace(req.Proxy))
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = solver.DefaultProfile
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = cfg.timeout
	}

	client, err := solver.BuildClient(solver.ClientConfig{
		Proxy:          proxy,
		Profile:        profile,
		TimeoutSeconds: timeout,
	})
	if err != nil {
		return failResult(out, start, err.Error())
	}

	s, err := solver.NewSolverWithClient(client, target, false)
	if err != nil {
		return failResult(out, start, err.Error())
	}

	res, err := s.Solve()
	if err != nil {
		return failResult(out, start, err.Error())
	}

	out.StatusCode = res.StatusCode
	out.UserAgent = solver.UserAgent

	all := client.GetCookies(u)
	seen := make(map[string]bool, len(all))
	for _, c := range all {
		if c != nil {
			seen[c.Name] = true
		}
	}
	for _, c := range res.Cookies {
		if c != nil && c.Name != "" && !seen[c.Name] {
			all = append(all, c)
			seen[c.Name] = true
		}
	}

	jar, header := cookiesToExport(all)
	out.Cookies = jar
	out.CookieHeader = header
	if header != "" {
		out.Cookie = "Cookie: " + header
	}

	out.CfClearance = jar["cf_clearance"]
	if out.CfClearance == "" {
		out.CfClearance = res.CfClearance
	}
	out.AntiBotCookies = detectAntiBotCookies(jar)
	out.Headers = flattenHeaders(res.Headers)

	out.Success = out.CfClearance != ""
	out.ElapsedMs = time.Since(start).Milliseconds()
	if !out.Success {
		out.Error = fmt.Sprintf("no cf_clearance cookie returned (status %d), site may not be a JSD challenge", res.StatusCode)
	}
	applyMode(&out)
	return out
}

func flattenHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}

func normalizeProxyURL(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		return s
	}
	if strings.Contains(s, "@") {
		return "http://" + s
	}
	parts := strings.Split(s, ":")
	switch {
	case len(parts) == 2: // host:port
		return "http://" + s
	case len(parts) >= 4: // host:port:user:pass
		host, port, user := parts[0], parts[1], parts[2]
		pass := strings.Join(parts[3:], ":")
		u := &url.URL{
			Scheme: "http",
			Host:   host + ":" + port,
			User:   url.UserPassword(user, pass),
		}
		return u.String()
	default:
		return s
	}
}

func cookiesToExport(cookies []*http.Cookie) (map[string]string, string) {
	out := make(map[string]string, len(cookies))
	var b strings.Builder
	first := true
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		out[c.Name] = c.Value
		if !first {
			b.WriteString("; ")
		}
		b.WriteString(c.Name)
		b.WriteByte('=')
		b.WriteString(c.Value)
		first = false
	}
	return out, b.String()
}

var antiBotCookieMarkers = []struct {
	name   string
	prefix string
}{
	{"cloudflare_clearance", "cf_clearance"},
	{"cloudflare_bm", "__cf_bm"},
	{"cloudflare_chl", "cf_chl_"},
}

func detectAntiBotCookies(jar map[string]string) []string {
	if len(jar) == 0 {
		return nil
	}
	var found []string
	seen := map[string]bool{}
	for name := range jar {
		ln := strings.ToLower(name)
		for _, m := range antiBotCookieMarkers {
			if seen[m.name] {
				continue
			}
			if strings.HasPrefix(ln, m.prefix) {
				found = append(found, m.name)
				seen[m.name] = true
			}
		}
	}
	return found
}

// ----- config / env -----

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func loadConfig() apiConfig {
	timeout := envInt("TIMEOUT_SEC", 30)
	if timeout < 5 {
		timeout = 5
	}
	return apiConfig{timeout: timeout}
}

func listenPort() int {
	port := envInt("PORT", 8191)
	if port < 1 || port > 65535 {
		return 8191
	}
	return port
}

func listenHost() string {
	h := strings.TrimSpace(os.Getenv("LISTEN_HOST"))
	if h == "" {
		return "127.0.0.1"
	}
	return h
}

func listenAddr() string {
	host := listenHost()
	port := strconv.Itoa(listenPort())
	if host == "" || host == "0.0.0.0" {
		return ":" + port
	}
	return net.JoinHostPort(host, port)
}

func serverURL() string {
	return "http://" + listenHost() + ":" + strconv.Itoa(listenPort())
}

func configSnapshotForAPI(cfg apiConfig, maxConc int) map[string]string {
	return map[string]string{
		"PORT":           strconv.Itoa(listenPort()),
		"LISTEN_HOST":    listenHost(),
		"TIMEOUT_SEC":    strconv.Itoa(cfg.timeout),
		"MAX_CONCURRENT": strconv.Itoa(maxConc),
		"PROFILE":        solver.DefaultProfile,
	}
}
