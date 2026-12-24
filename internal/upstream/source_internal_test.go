package upstream

import (
	"strings"
	"testing"
)

func TestVerifiedAssets(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		engine string
		arch   string
		file   string
	}{
		{"egress", "amd64", "sing-box-1.14.10-linux-amd64-musl.tar.gz"},
		{"egress", "arm64", "sing-box-1.14.10-linux-arm64-musl.tar.gz"},
		{"xray", "amd64", "Xray-linux-64.zip"},
		{"xray", "arm64", "Xray-linux-arm64-v8a.zip"},
	} {
		r := release{Tag: "v1.14.10", Assets: []asset{{Name: tc.file, Digest: digest}}}
		got, err := binary(r, tc.engine, tc.arch)
		if err != nil || !strings.HasSuffix(got, "/"+tc.file) {
			t.Fatal(got, err)
		}
		r.Assets[0].Digest = ""
		if _, err = binary(r, tc.engine, tc.arch); err == nil {
			t.Fatal("accepted a missing checksum")
		}
		r.Assets[0].Digest = digest
		r.Tag = "v1.14.10-rc.1"
		if _, err = binary(r, tc.engine, tc.arch); err == nil {
			t.Fatal("accepted prerelease")
		}
	}
}
