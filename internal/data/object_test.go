package data_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/data"
)

func FuzzDecodeObjectBytes(f *testing.F) {
	for _, raw := range []string{
		`{}`, `null`, `{} {}`, `{"a":1,"a":null}`, `{"n":9007199254740993,"other":[1e-8,-0,[],false,{},null]}`,
		`{"x":"\ud83d\ude03","y":"\ud800"}`, `{"a":[}`, `{"a":{"b":1},"a":{"c":2}}`,
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(raw), &fields); err == nil && fields != nil {
			got, err := data.DecodeFloatObjectBytes([]byte(raw))
			if err != nil || !reflect.DeepEqual(got, fields) {
				t.Fatalf("float object = %#v (%v), want %#v", got, err, fields)
			}
		}
		want, wantErr := data.Decode(strings.NewReader(raw))
		for _, hint := range []int{0, 8} {
			got, err := data.DecodeObjectBytes([]byte(raw), hint)
			if (err == nil) != (wantErr == nil) || !reflect.DeepEqual(got, want) {
				t.Fatalf("DecodeObjectBytes(hint=%d) = %#v (%v), Decode = %#v (%v)", hint, got, err, want, wantErr)
			}
		}
	})
}
