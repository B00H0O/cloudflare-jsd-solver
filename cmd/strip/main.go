package main

import (
	"bytes"
	"fmt"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
)

func main() {
	root := os.Args[1]
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Ext(p) != ".go" {
			return nil
		}
		src, _ := os.ReadFile(p)
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, p, src, 0) // mode 0 = comments not parsed -> dropped
		if perr != nil {
			fmt.Println("skip", p, perr)
			return nil
		}
		var buf bytes.Buffer
		if e := format.Node(&buf, fset, f); e != nil {
			fmt.Println("fmt err", p, e)
			return nil
		}
		os.WriteFile(p, buf.Bytes(), 0644)
		fmt.Println("stripped", p)
		return nil
	})
}
