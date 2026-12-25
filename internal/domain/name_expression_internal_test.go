package domain

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func FuzzNameExpression(f *testing.F) {
	for _, expr := range []string{
		`(^|\.)cdn(21|22)\.(example|org)$`, `(^|\.)c(a|b.+)\.example$`, `(^|\.)c(a|)\.example$`,
		`(^|\.)cdn[0-9]{2}\.example$`, `(^|\.)c([a-z][0-9]?)?\.example$`,
		`(^|\.)c[0-9]{0,3}\.example$`, `(^|\.)c(1|234)\.example$`,
		`(^|\.)x(?i:yz)$`, `(^|\.)foo(?m:$)`, `(^|\.)x[a-z]{33}$`,
		`(^|\.)foo$|bar`, `(?i)foo`, `(?:abc)?def`, `(^|\.)c(a?)$\z`,
		`(^|\.)c([0-9]?){20}$`, `(^|\.)x\x{FFFD}$`, `(^|\.)x.+\.example$`,
	} {
		for _, name := range []string{"cdn21.example", "a.cdn21.example", "fcdn21.example", "c.example", "cb2.example", "c123.example", "xyz", "foo\n", "bar", "x\xff", ""} {
			f.Add(expr, name)
		}
	}
	f.Fuzz(func(t *testing.T, expr, name string) {
		if len(expr) > 253 || len(name) > 512 {
			return
		}
		ref, err := regexp.Compile(expr)
		if err != nil {
			return
		}
		fn, err := compileNameExpression(expr)
		if err != nil || fn(name) != ref.MatchString(name) {
			t.Fatalf("%q on %q differs from regexp: %v", expr, name, err)
		}
	})
}

func TestNameBuckets(t *testing.T) {
	var b IndexBuilder
	names := append(make([]string, 0, 608), "a", "a-a", "a.a", "a0", "az", "0", "z", "zz")
	for i := range 600 {
		names = append(names, fmt.Sprintf("x%d.example", i))
	}
	for _, name := range names {
		b.Add("domain:" + name)
	}
	idx, err := DecodeRouteIndex(b.Encode())
	if err != nil || idx.suffix.buckets == nil {
		t.Fatal("missing buckets", err)
	}
	for _, name := range names {
		if !idx.suffix.contains(name) || idx.suffix.contains(name+".invalid") || idx.suffix.contains(strings.ToUpper(name)+"!") {
			t.Fatal(name)
		}
	}
}
