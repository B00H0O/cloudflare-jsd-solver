// abtest: A/B proof for the JSD solver on one url.
// go run ./cmd/abtest <url> [profile] [proxy]
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	http "github.com/bogdanfinn/fhttp"

	"github.com/fxnatic/jsd-solver-go/solver"
)

type arm struct {
	status     int
	mitigated  string
	hasSensor  bool
	hasParams  bool
	length     int
	blocked    bool
	passed     bool
}

func classify(body string, status int, hdr http.Header) arm {
	lb := strings.ToLower(body)
	a := arm{
		status:    status,
		mitigated: hdr.Get("cf-mitigated"),
		hasSensor: strings.Contains(body, "__CF$cv$params"),
		length:    len(body),
	}
	a.hasParams = a.hasSensor
	managed := a.mitigated == "challenge" || strings.Contains(lb, "just a moment")
	a.blocked = status == 403 || managed || a.hasSensor
	a.passed = status >= 200 && status < 300 && !a.hasSensor && !managed
	return a
}

func (a arm) String() string {
	verdict := "OTHER"
	switch {
	case a.blocked:
		verdict = "BLOCKED"
	case a.passed:
		verdict = "PASS"
	}
	return fmt.Sprintf("http=%d cf-mitigated=%q sensor=%v len=%d -> %s",
		a.status, a.mitigated, a.hasSensor, a.length, verdict)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: abtest <url> [profile] [proxy]")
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

	fmt.Printf("=== %s ===\n", target)

	bodyA, statusA, hdrA := get(client, target)
	armA := classify(bodyA, statusA, hdrA)
	fmt.Printf("ARM A (plain, no solver): %s\n", armA)

	s, err := solver.NewSolverWithClient(client, target, false)
	if err != nil {
		fmt.Println("solver init:", err)
		os.Exit(1)
	}
	res, err := s.Solve()
	if err != nil {
		fmt.Printf("SOLVE FAILED: %v\n", err)
		fmt.Println("DIFFERENTIAL: N (solver could not mint clearance)")
		os.Exit(0)
	}
	clip := res.CfClearance
	if len(clip) > 24 {
		clip = clip[:24] + "..."
	}
	fmt.Printf("solve: http=%d cf_clearance=%q\n", res.StatusCode, clip)

	bodyB, statusB, hdrB := get(client, target)
	armB := classify(bodyB, statusB, hdrB)
	fmt.Printf("ARM B (with solver):      %s\n", armB)

	proven := armA.blocked && armB.passed
	fmt.Printf("DIFFERENTIAL PROVEN: %v  (A blocked=%v, B passed=%v)\n", proven, armA.blocked, armB.passed)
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
