//go:build windows
// Cloudflare JSD Solver | Made by @B00H0 | t.me/HK407
package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/term"
)

const (
	appName    = "Cloudflare JSD Solver"
	appVersion = "v1.0"
)

const (
	ansiReset      = "\033[0m"
	ansiBoldCyan   = "\033[1;36m"
	ansiBoldYellow = "\033[1;33m"
	ansiDim        = "\033[2m"
	ansiDimCyan    = "\033[2;36m"
	ansiWhite      = "\033[37m"
	ansiCyan       = "\033[36m"
	ansiYellow     = "\033[33m"
	ansiGreen      = "\033[32m"
	ansiRed        = "\033[31m"
	ansiMagenta    = "\033[35m"
)

var bannerArt = []string{
	` ██████╗███████╗    ███████╗ ██████╗ ██╗    ██╗   ██╗███████╗██████╗ `,
	`██╔════╝██╔════╝    ██╔════╝██╔═══██╗██║    ██║   ██║██╔════╝██╔══██╗`,
	`██║     █████╗      ███████╗██║   ██║██║    ██║   ██║█████╗  ██████╔╝`,
	`██║     ██╔══╝      ╚════██║██║   ██║██║    ╚██╗ ██╔╝██╔══╝  ██╔══██╗`,
	`╚██████╗██║         ███████║╚██████╔╝███████╗╚████╔╝ ███████╗██║  ██║`,
	` ╚═════╝╚═╝         ╚══════╝ ╚═════╝ ╚══════╝ ╚═══╝  ╚══════╝╚═╝  ╚═╝`,
}

const bannerSeparator = "───────────────────────────"

func enableVT() {
	if runtime.GOOS != "windows" {
		return
	}
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	getConsoleMode := kernel32.NewProc("GetConsoleMode")
	setConsoleMode := kernel32.NewProc("SetConsoleMode")
	handle, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err != nil {
		return
	}
	var mode uint32
	getConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&mode)))
	setConsoleMode.Call(uintptr(handle), uintptr(mode|0x0004))
}

func termWidth() int {
	w, _, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || w <= 0 {
		return 80
	}
	return w
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func centerLine(text string, width int) string {
	t := strings.TrimSpace(text)
	t = truncateRunes(t, width)
	pad := (width - utf8.RuneCountInString(t)) / 2
	if pad < 0 {
		pad = 0
	}
	return strings.Repeat(" ", pad) + t + strings.Repeat(" ", width-pad-utf8.RuneCountInString(t))
}

func centerColored(colored, visible string, width int) string {
	n := utf8.RuneCountInString(visible)
	if n >= width {
		return colored
	}
	pad := (width - n) / 2
	return strings.Repeat(" ", pad) + colored + strings.Repeat(" ", width-pad-n)
}

func centerInWidth(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	left := (width - n) / 2
	right := width - n - left
	return strings.Repeat(" ", left) + s + strings.Repeat(" ", right)
}

func shorten(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return truncateRunes(s, max-3) + "..."
}

func statusColorFor(status int) string {
	switch {
	case status >= 200 && status < 300:
		return ansiGreen
	case status >= 500:
		return ansiRed
	case status >= 400:
		return ansiMagenta
	case status >= 300:
		return ansiYellow
	default:
		return ansiGreen
	}
}

func formatLatency(d time.Duration) string {
	s := d.Round(time.Millisecond).String()
	if strings.HasSuffix(s, "µs") {
		s = strings.TrimSuffix(s, "µs") + "us"
	}
	return centerInWidth(s, 8)
}

func solveLogMeta(res SolveResult) string {
	if res.Success {
		return "Clearance " + ansiGreen + "OK" + ansiMagenta + fmt.Sprintf(" | Cookies:%d", len(res.Cookies))
	}
	if res.Error != "" {
		return "err: " + shorten(res.Error, 40)
	}
	return "no clearance"
}

func printBanner() {
	enableVT()
	termW := termWidth()

	os.Stdout.WriteString("\033[2J\033[H\n")

	artWidth := 0
	for _, line := range bannerArt {
		if n := utf8.RuneCountInString(line); n > artWidth {
			artWidth = n
		}
	}
	if artWidth > termW {
		artWidth = termW
	}
	leftPad := (termW - artWidth) / 2
	if leftPad < 0 {
		leftPad = 0
	}
	for _, line := range bannerArt {
		art := truncateRunes(line, artWidth)
		os.Stdout.WriteString(strings.Repeat(" ", leftPad) + ansiBoldCyan + art + ansiReset + "\n")
	}

	os.Stdout.WriteString("\n\n")

	subtitle := appName + "  |  By @B00H0  |  t.me/HK407"
	os.Stdout.WriteString(centerColored(ansiBoldCyan+subtitle+ansiReset, subtitle, termW) + "\n")
	os.Stdout.WriteString("\n")

	serverLine := "Server: " + serverURL()
	os.Stdout.WriteString(centerColored(ansiWhite+serverLine+ansiReset, serverLine, termW) + "\n")
	os.Stdout.WriteString(ansiDim + centerLine(bannerSeparator, termW) + ansiReset + "\n\n")
}

func printRequestLine(start time.Time, method, urlStr string, httpStatus int, meta string) {
	ts := start.Format("15:04:05")
	statusStr := strconv.Itoa(httpStatus)
	if httpStatus == 0 {
		statusStr = "-"
	}
	disp := strings.TrimPrefix(strings.TrimPrefix(urlStr, "https://"), "http://")
	sep := ansiDimCyan + "|" + ansiReset
	sp := " " + sep + " "
	line := ansiCyan + "[" + ts + "]" + ansiReset + sp +
		statusColorFor(httpStatus) + statusStr + ansiReset + sp +
		ansiYellow + formatLatency(time.Since(start)) + ansiReset + sp +
		ansiBoldYellow + method + ansiReset + " " +
		ansiCyan + shorten(disp, 32) + ansiReset + sp +
		ansiMagenta + meta + ansiReset
	fmt.Println(line)
}

func printSolveLog(start time.Time, req SolveRequest, res SolveResult, httpStatus int) {
	if res.Success && res.StatusCode > 0 {
		httpStatus = res.StatusCode
	}
	printRequestLine(start, "POST", req.URL, httpStatus, solveLogMeta(res))
}

func suppressStdLog() {
	log.SetOutput(io.Discard)
}
