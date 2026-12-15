package etag

import (
	"net/http"
	"testing"
)

func TestConditionalEntityTagComparison(t *testing.T) {
	tests := []struct {
		name, condition, etag string
		weak, want            bool
	}{
		{"strong", `"rev"`, `"rev"`, false, true},
		{"weak condition rejected by if-match", `W/"rev"`, `"rev"`, false, false},
		{"weak current rejected by if-match", `"rev"`, `W/"rev"`, false, false},
		{"weak current accepted by if-none-match", `"rev"`, `W/"rev"`, true, true},
		{"two weak tags", `W/"rev"`, `W/"rev"`, true, true},
		{"wildcard matches existing weak representation", "*", `W/"rev"`, false, true},
		{"opaque tag may contain commas", `"other", "rev,2"`, `"rev,2"`, false, true},
		{"space", `"rev", "bad tag"`, `"rev"`, false, false},
		{"tab", "\"rev\", W/\"a\tb\"", `"rev"`, true, false},
		{"DEL", "\"rev\", \"\x7f\"", `"rev"`, false, false},
		{"NUL", "\"\x00\", \"rev\"", `"rev"`, false, false},
		{"valid octets", "\"!#~\x80\xff\", \"\"", `""`, false, true},
		{"invalid tail cannot match", `"rev", unmatched`, `"rev"`, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Matches(tt.condition, tt.etag, tt.weak); got != tt.want {
				t.Fatalf("Matches(%q, %q, %v) = %v, want %v", tt.condition, tt.etag, tt.weak, got, tt.want)
			}
		})
	}
}

func TestCombinedConditionalFields(t *testing.T) {
	header := http.Header{}
	header.Add("If-Match", `"before"`)
	header.Add("If-Match", `"current"`)
	header.Add("If-None-Match", `W/"current"`)
	if IfMatchFailed(header, `"current"`) {
		t.Fatal("second field line should satisfy If-Match")
	}
	if ReadPreconditions(header).Allows(`"current"`) {
		t.Fatal("the matching If-None-Match must reject the change")
	}
}
