// decode: deobfuscate a captured JSD script to get its LZ alphabet, then
// decompress a captured oneshot payload to reveal the real fingerprint JSON.
//
//	go run ./cmd/decode capture/real_script.network-response capture/real_oneshot.network-request [out.json]
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/t14raptor/go-fast/parser"

	"github.com/fxnatic/jsd-solver-go/utils"
	"github.com/fxnatic/jsd-solver-go/visitors"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("usage: decode <script-file> <payload-file> [out.json]")
		os.Exit(1)
	}
	scriptBytes, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	payload, err := os.ReadFile(os.Args[2])
	if err != nil {
		panic(err)
	}

	prog, err := parser.ParseFile(string(scriptBytes))
	if err != nil {
		panic(fmt.Errorf("parse: %w", err))
	}
	res, err := visitors.DeobfuscateCf(prog)
	if err != nil {
		panic(fmt.Errorf("deobf: %w", err))
	}
	fmt.Printf("LZ alphabet: %q (len %d)\n", res.LZAlphabet, len(res.LZAlphabet))

	lz := utils.NewLZString(res.LZAlphabet)
	decoded := lz.DecompressFromBase64(strings.TrimSpace(string(payload)))
	fmt.Printf("compressed payload: %d bytes -> decoded: %d bytes\n", len(payload), len(decoded))

	if decoded == "" {
		fmt.Println("DECODE FAILED (empty), alphabet mismatch?")
		return
	}

	out := "capture/real_payload.json"
	if len(os.Args) > 3 {
		out = os.Args[3]
	}
	os.WriteFile(out, []byte(decoded), 0644)
	fmt.Printf("wrote %s\n\n", out)

	// preview
	if len(decoded) > 1500 {
		fmt.Println(decoded[:1500] + "\n...[truncated]")
	} else {
		fmt.Println(decoded)
	}
}
