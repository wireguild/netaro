package domain

import (
	"strconv"
	"strings"
	"uuid"
)

// DNSAnswerKey keeps a learned answer scoped to the policy and resolver
// configuration. Static answers are keyed by the original resolver query.
type DNSAnswerKey struct {
	Scope LearnedScope
	Type  uint16
	Name  string
}
type LearnedScope struct {
	Policy     uuid.UUID
	Resolver   string
	Generation int
}

func (s LearnedScope) Question(typ uint16, name string) DNSAnswerKey {
	return DNSAnswerKey{Scope: s, Type: typ, Name: name}
}

func (k DNSAnswerKey) MarshalText() ([]byte, error) {
	if k.Scope == (LearnedScope{}) {
		return []byte(k.Name), nil
	}

	b := append([]byte(k.Scope.Resolver), "learn:"...)
	b, _ = k.Scope.Policy.AppendText(b)
	b = strconv.AppendInt(append(b, ':'), int64(k.Scope.Generation), 10)
	b = strconv.AppendUint(append(b, ':'), uint64(k.Type), 10)

	return append(append(b, ':'), k.Name...), nil
}

func (k *DNSAnswerKey) UnmarshalText(text []byte) error {
	resolver, rest, learned := strings.Cut(string(text), "/learn:")
	if !learned {
		*k = DNSAnswerKey{Name: resolver}
		return nil
	}

	raw, rest, _ := strings.Cut(rest, ":")
	id, ok := ParseID(raw)
	generation, rest, _ := strings.Cut(rest, ":")
	gen, e := strconv.Atoi(generation)
	q, name, _ := strings.Cut(rest, ":")

	typ, err := strconv.ParseUint(q, 10, 16)
	if !ok || e != nil || gen < 1 || err != nil || name == "" {
		return ErrInvalid
	}

	*k = LearnedScope{Policy: id, Generation: gen, Resolver: resolver + "/"}.Question(uint16(typ), name)

	return nil
}

// RuleUsageKey retains the console's concatenated key only on the wire.
type RuleUsageKey struct {
	Policy uuid.UUID
	Rule   string
}

func (k RuleUsageKey) MarshalText() ([]byte, error) {
	b, _ := k.Policy.AppendText(make([]byte, 0, IDTextLen+len(k.Rule)))
	return append(b, k.Rule...), nil
}

func (k *RuleUsageKey) UnmarshalText(text []byte) error {
	if len(text) <= IDTextLen {
		return ErrInvalid
	}

	id, ok := ParseID(text[:IDTextLen])
	if !ok {
		return ErrInvalid
	}

	*k = RuleUsageKey{id, string(text[IDTextLen:])}

	return nil
}
