package domain_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/domain"
)

func TestReportKeyWireFormat(t *testing.T) {
	id := domain.NewID()
	p := domain.Resource{ID: id, Generation: 12, DNS: "1.1.1.1"}
	r := domain.Report{Answers: map[domain.DNSAnswerKey]domain.DNSAnswer{p.LearnedPrefix().Question(28, "www.example"): {Until: 12}, {Name: p.DNSKey("example")}: {Until: 20}}, RuleUsage: map[domain.RuleUsageKey]int64{{Policy: id, Rule: "@rule"}: 55}}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), "1.1.1.1/learn:"+id.String()+":12:28:www.example") || !strings.Contains(string(b), id.String()+"@rule") {
		t.Fatal(string(b), err)
	}
	var got domain.Report
	if err = json.Unmarshal(b, &got); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatal(got, err)
	}
}
