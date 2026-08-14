package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strings"
)

// merge <pkg> <out> <in1> <in2> ...
func main() {
	pkg := os.Args[1]
	out := os.Args[2]
	ins := os.Args[3:]

	type imp struct{ alias, path string }
	seen := map[string]bool{}
	var imps []imp
	var bodies []string
	fset := token.NewFileSet()

	for _, in := range ins {
		src, err := os.ReadFile(in)
		if err != nil {
			panic(err)
		}
		f, err := parser.ParseFile(fset, in, src, 0)
		if err != nil {
			panic(fmt.Errorf("%s: %w", in, err))
		}
		bodyStart := f.Name.End()
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.IMPORT {
				continue
			}
			if gd.End() > bodyStart {
				bodyStart = gd.End()
			}
			for _, s := range gd.Specs {
				is := s.(*ast.ImportSpec)
				a := ""
				if is.Name != nil {
					a = is.Name.Name
				}
				key := a + "|" + is.Path.Value
				if !seen[key] {
					seen[key] = true
					imps = append(imps, imp{a, is.Path.Value})
				}
			}
		}
		off := fset.Position(bodyStart).Offset
		bodies = append(bodies, strings.Trim(string(src[off:]), "\n"))
	}

	var b strings.Builder
	b.WriteString("package " + pkg + "\n\nimport (\n")
	for _, im := range imps {
		if im.alias != "" {
			b.WriteString("\t" + im.alias + " " + im.path + "\n")
		} else {
			b.WriteString("\t" + im.path + "\n")
		}
	}
	b.WriteString(")\n\n")
	b.WriteString(strings.Join(bodies, "\n\n"))
	b.WriteString("\n")

	if err := os.WriteFile(out, []byte(b.String()), 0644); err != nil {
		panic(err)
	}
	exec.Command("gofmt", "-w", out).Run()
	fmt.Println("merged", len(ins), "->", out)
}
