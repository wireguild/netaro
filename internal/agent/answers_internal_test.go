package agent

import (
	"testing"
	"time"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
)

func TestRouteAnswers(t *testing.T) {
	now := time.Now()
	a := answer{ips: []string{"8.8.8.8"}, until: now.Add(time.Minute)}
	w := gateway{
		hostRuntime: &hostRuntime{answers: map[string]answer{
			"1.1.1.1/current.example": a,
			"1.1.1.1/old.example":     a,
			"1.1.1.1/static.example":  a,
			"1.1.1.1/stale.example":   {ips: a.ips, until: now},
		}}}
	var p domain.Resource
	p.Kind = domain.KindPolicy
	p.DNS = "1.1.1.1"
	p.Domains = map[string][]string{"current.example": nil, "static.example": {"8.8.4.4"}, "stale.example": nil}
	r := new(domain.Report)
	recordRouting(r, &w, map[uuid.UUID]domain.Resource{uuid.MustParse("018f0000-0000-7000-8000-7cd9f8ae2569"): p}, nil, true)
	if len(r.Answers) != 1 || r.Answers[domain.DNSAnswerKey{Name: "1.1.1.1/current.example"}].Until != a.until.Unix() {
		t.Fatal(r.Answers)
	}
}
