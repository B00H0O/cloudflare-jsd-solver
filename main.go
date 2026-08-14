// Cloudflare JSD Solver | Made by @B00H0 | t.me/HK407
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v2"
)

type appState struct {
	solveSem chan struct{}
	maxConc  int
}

func newApp() *appState {
	max := envInt("MAX_CONCURRENT", 50)
	if max < 1 {
		max = 1
	}
	return &appState{
		solveSem: make(chan struct{}, max),
		maxConc:  max,
	}
}

func (a *appState) acquire() { a.solveSem <- struct{}{} }
func (a *appState) release() { <-a.solveSem }

const jsonBodyHint = `send one JSON object, e.g. {"url":"flytap.com","proxy":"http://user:pass@host:port"}`

func parseSolveBody(c *fiber.Ctx) (SolveRequest, error) {
	var body SolveRequest
	raw := bytes.TrimSpace(bytes.TrimPrefix(c.Body(), []byte{0xEF, 0xBB, 0xBF}))

	if len(raw) > 0 {
		if raw[0] == '{' {
			if err := json.Unmarshal(raw, &body); err != nil {
				return body, errors.New("invalid json: " + err.Error() + "; " + jsonBodyHint)
			}
		} else {
			line := string(raw)
			if i := strings.IndexAny(line, "\r\n"); i >= 0 {
				line = line[:i]
			}
			line = strings.TrimSpace(line)
			lo := strings.ToLower(line)
			if strings.HasPrefix(lo, "http://") || strings.HasPrefix(lo, "https://") || !strings.ContainsAny(line, " \t") {
				body.URL = line
			} else {
				return body, errors.New("body is not valid JSON or a URL; " + jsonBodyHint)
			}
		}
	}

	if body.URL == "" {
		body.URL = strings.TrimSpace(c.Get("X-Target-URL"))
	}
	if body.Proxy == "" {
		for _, h := range []string{"X-Proxy", "Proxy-URL", "X-BooHo-Proxy-URL", "X-Proxy-URL"} {
			if v := strings.TrimSpace(c.Get(h)); v != "" {
				body.Proxy = v
				break
			}
		}
	}
	if body.Profile == "" {
		body.Profile = strings.TrimSpace(c.Get("X-Profile"))
	}
	if body.Mode == "" {
		body.Mode = strings.TrimSpace(c.Get("X-Mode"))
	}
	return body, nil
}

func readEnvFile() {
	f, err := os.Open(".env")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, "=")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:i])
		v := strings.TrimSpace(line[i+1:])
		for _, sep := range []string{" #", "\t#"} {
			if idx := strings.Index(v, sep); idx >= 0 {
				v = strings.TrimSpace(v[:idx])
			}
		}
		if k == "" {
			continue
		}
		if _, exists := os.LookupEnv(k); !exists {
			os.Setenv(k, v)
		}
	}
}

func main() {
	readEnvFile()

	app := newApp()
	cfg := loadConfig()
	listen := listenAddr()

	f := fiber.New(fiber.Config{
		DisableStartupMessage: true,
		AppName:               "cloudflare-jsd-solver",
		BodyLimit:             64 * 1024,
	})

	f.Get("/", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"service": "cloudflare-jsd-solver",
			"name":    appName,
			"version": appVersion,
			"author":  "@B00H0 | t.me/HK407",
			"solve":   `POST /solve JSON {"url":"...","mode":"full","proxy":"host:port:user:pass"}`,
			"alias":   "POST /harvest, same handler",
			"modes":   "full (default) | clearance | cookies | headers | user_agent",
			"headers": "X-Target-URL, X-Mode, X-Profile, and proxy via X-Proxy / Proxy-URL / X-BooHo-Proxy-URL",
			"returns": "always JSON. envelope: success, elapsed, status_code, mode, error. payload by mode.",
			"note":    "cf_clearance is IP + User-Agent bound: solve through the SAME proxy you replay with, and send the returned user_agent",
			"scope":   "silent JSD challenges only (__CF$cv$params). NOT managed/orchestrate 'Just a moment...' or Turnstile.",
			"env":     configSnapshotForAPI(cfg, app.maxConc),
		})
	})

	solveHandler := func(c *fiber.Ctx) error {
		start := time.Now()

		body, err := parseSolveBody(c)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(failResult(SolveResult{}, start, err.Error()))
		}
		if strings.TrimSpace(body.URL) == "" {
			return c.Status(fiber.StatusBadRequest).JSON(failResult(SolveResult{}, start, "missing url (body or X-Target-URL header)"))
		}

		app.acquire()
		res := runSolve(body, cfg)
		app.release()

		status := fiber.StatusOK
		if !res.Success {
			switch {
			case strings.HasPrefix(res.Error, "missing"), strings.HasPrefix(res.Error, "invalid"):
				status = fiber.StatusBadRequest
			case strings.Contains(res.Error, "timeout"), strings.Contains(res.Error, "deadline"):
				status = fiber.StatusGatewayTimeout
			default:
				status = fiber.StatusBadGateway
			}
		}

		printSolveLog(start, body, res, status)
		return c.Status(status).JSON(res)
	}
	f.Post("/solve", solveHandler)
	f.Post("/harvest", solveHandler)

	suppressStdLog()
	printBanner()

	errCh := make(chan error, 1)
	go func() {
		errCh <- f.Listen(listen)
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatal(err)
		}
	case <-quit:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := f.ShutdownWithContext(ctx); err != nil {
		log.Printf("cloudflare-jsd-solver: http shutdown: %v", err)
	}
}
