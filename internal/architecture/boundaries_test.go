package architecture_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Check production sources only. Integration tests may seed and inspect SQLite.
func TestPackageBoundaries(t *testing.T) {
	sqlText := regexp.MustCompile(`(?i)^\s*(SELECT\s+.+\s+FROM\s+|INSERT\s+(OR\s+\w+\s+)?INTO\s+|UPDATE\s+\w+\s+SET\s+|DELETE\s+FROM\s+|CREATE\s+TABLE\s+)`)

	for _, pkg := range []string{"agent", "app", "domain", "settings", "master", "recovery", "nodestore", "syncwire", "protection"} {
		files, err := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s sources: %v", pkg, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			fs := token.NewFileSet()
			file, err := parser.ParseFile(fs, name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			checkImports(t, pkg, name, file)
			if pkg != "nodestore" {
				checkQueries(t, fs, file, sqlText)
			}
		}
	}
}

func checkImports(t *testing.T, pkg, name string, file *ast.File) {
	t.Helper()
	const internal = "github.com/wireguild/netaro/internal/"
	rules := pkg == "domain" || pkg == "settings" || pkg == "syncwire" || pkg == "protection"
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		switch path {
		case internal + "agent", internal + "master":
			if pkg != "app" {
				t.Errorf("%s imports %s, wire roles in app", name, path)
			}
		case "github.com/liustack/sqlite":
			if pkg != "nodestore" {
				t.Errorf("%s imports SQLite driver outside nodestore", name)
			}
		case "database/sql":
			if pkg == "agent" || rules {
				t.Errorf("%s imports %s, keep SQL in nodestore", name, path)
			}
		case "os", "os/exec", "net/http", internal + "nodestore":
			if rules {
				t.Errorf("%s imports %s, keep system dependencies outside domain rules", name, path)
			}
		}
	}
}

func checkQueries(t *testing.T, fs *token.FileSet, file *ast.File, sqlText *regexp.Regexp) {
	t.Helper()
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			value, err := strconv.Unquote(lit.Value)
			if err == nil && sqlText.MatchString(value) {
				t.Errorf("%s SQL belongs in nodestore", fs.Position(lit.Pos()))
			}

			return false
		}

		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch selector.Sel.Name {
		case "Scan":
			if len(call.Args) > 1 {
				t.Errorf("%s map SQL columns to named fields in nodestore", fs.Position(call.Pos()))
			}
		case "QueryRowContext", "QueryContext", "ExecContext", "PrepareContext", "QueryRow", "Prepare":
			t.Errorf("%s move %s to nodestore", fs.Position(call.Pos()), selector.Sel.Name)
		}
		return true
	})
}
