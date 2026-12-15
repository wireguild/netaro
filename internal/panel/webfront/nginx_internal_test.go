package webfront

import (
	"slices"
	"testing"
)

func TestNginxIncludesOnlyAbsoluteWildcardDirectories(t *testing.T) {
	dump := "# include /ignored/*;\ninclude relative/*.conf;\n include \"/etc/nginx/conf.d/*.conf\";\ninclude /etc/nginx/default.conf;\ninclude /etc/nginx/sites-enabled/*;\n"
	if got := nginxIncludes(dump); !slices.Equal(got, []string{"/etc/nginx/conf.d", "/etc/nginx/sites-enabled"}) {
		t.Fatalf("includes: %q", got)
	}
}
