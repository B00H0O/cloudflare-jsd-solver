package visitors

import (
	"fmt"
	"strings"

	fastgen "github.com/t14raptor/go-fast/generator"
	"github.com/t14raptor/go-fast/parser"
)

func DebugReport(src string) (report, deobfuscated string, err error) {
	var b strings.Builder

	p, perr := parser.ParseFile(src)
	if perr != nil {
		return "", "", fmt.Errorf("parse: %w", perr)
	}
	inlineConstantObjects(p)

	offset := extractOffset(p)
	fmt.Fprintf(&b, "offset      = %d\n", offset)

	target := extractTarget(p)
	fmt.Fprintf(&b, "target      = %d\n", target)

	rot := extractRotationExpr(p)
	if rot.Expr != nil {
		fmt.Fprintf(&b, "rotation    = %s\n", fastgen.Generate(&rot))
	} else {
		fmt.Fprintf(&b, "rotation    = <nil>\n")
	}

	if aliases, aerr := collectAliases(p); aerr != nil {
		fmt.Fprintf(&b, "aliases     = ERROR: %v\n", aerr)
	} else {
		fmt.Fprintf(&b, "aliases     = %d found\n", len(aliases))
	}

	raw, delim := extractStringTable(p)
	parts := strings.Split(raw, delim)
	fmt.Fprintf(&b, "stringtable = %d entries (delim %q)\n", len(parts), delim)
	if offset != 0 && raw != "" {
		fmt.Fprintf(&b, "wkMap       = %v\n", extractWKMap(p, offset, len(parts)))
	}

	alpha := extractLZAlphabet(p)
	fmt.Fprintf(&b, "lzAlphabet  = %q (len %d)\n", alpha, len(alpha))

	p2, _ := parser.ParseFile(src)
	res, derr := DeobfuscateCf(p2)
	if derr != nil {
		fmt.Fprintf(&b, "DeobfuscateCf: FAILED: %v\n", derr)
		return b.String(), fastgen.Generate(p2), derr
	}
	fmt.Fprintf(&b, "DeobfuscateCf: OK (alphabet len %d)\n", len(res.LZAlphabet))
	return b.String(), fastgen.Generate(p2), nil
}
