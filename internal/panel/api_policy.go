package panel

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/web/etag"
)

type routingPatch struct {
	Default   *string         `json:"default"`
	Strict    *bool           `json:"strict"`
	Balance   *data.Object    `json:"balance"`
	Rules     json.RawMessage `json:"rules"`
	RuleOrder *[]string       `json:"ruleOrder"`
	RuleState *struct {
		ID      string `json:"id"`
		Enabled *bool  `json:"enabled"`
	} `json:"ruleState"`
}

type traceInput struct {
	Destination    string `json:"destination"`
	ClientID       string `json:"clientId"`
	PolicyRevision string `json:"policyRevision"`
}

func (p *Panel) policyV1(w http.ResponseWriter, r *http.Request, base string) (int, any, error) {
	if r.Method == http.MethodGet {
		policy := data.Map(p.store.Snapshot()[keyRouting])
		tag := routingTag(policy)

		return configurationV1(w, r, tag, data.Object{keyPolicy: policy, keyRevision: tag})
	}

	if r.Method != http.MethodPatch {
		return 0, nil, methodRequired(w, "GET, PATCH")
	}

	preconditions := etag.ReadPreconditions(r.Header)
	if preconditions.IfMatch == "" {
		return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
	}

	input, err := v1Decode[routingPatch](w, r, defaultAPIBodyLimit, true)
	if err != nil {
		return 0, nil, err
	}

	body := data.Object{}
	if input.Default != nil {
		body[keyDefault] = *input.Default
	}

	if input.Strict != nil {
		body["strict"] = *input.Strict
	}

	if input.Balance != nil {
		body["balance"] = *input.Balance
	}

	if input.RuleOrder != nil {
		body["ruleOrder"] = *input.RuleOrder
	}

	if input.Rules != nil && input.RuleOrder != nil {
		return 0, nil, invalid("err.bad_rule_order", "ruleOrder")
	}

	if change := input.RuleState; change != nil {
		if !routeid.Valid(change.ID) || change.Enabled == nil || input.Rules != nil || len(body) != 0 {
			return 0, nil, invalid("err.bad_value", "ruleState")
		}

		body["ruleState"] = data.Object{"id": change.ID, keyEnabled: *change.Enabled}
	}

	if input.Rules != nil {
		rules, err := data.DecodeBounded[[]any](bytes.NewReader(input.Rules), defaultAPIBodyLimit)
		if err != nil || !patchNumbersInRange(rules) {
			return 0, nil, invalid("err.bad_value", keyRules)
		}

		if err := p.validateRoutingDNS(r.Context(), p.store.Snapshot(), rules); err != nil {
			return 0, nil, err
		}

		body[keyRules] = rules
	}

	if len(body) == 0 {
		return 0, nil, invalid("err.bad_value", keyPolicy)
	}

	return p.savePolicyOperation(w, r, base, preconditions, body)
}

// Keep the overflow checks of json.Unmarshal on exit and rule patches,
// while retaining the original decimal for field validation.
func patchNumbersInRange(value any) bool {
	switch v := value.(type) {
	case json.Number:
		_, err := v.Float64()
		return err == nil
	case data.Object:
		for _, field := range v {
			if !patchNumbersInRange(field) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !patchNumbersInRange(item) {
				return false
			}
		}
	}

	return true
}

func (p *Panel) traceV1(w http.ResponseWriter, r *http.Request) (int, any, error) {
	method := r.Method
	if method != http.MethodPost {
		return 0, nil, methodRequired(w, http.MethodPost)
	}

	body, err := v1Decode[traceInput](w, r, 16<<10, true)
	if err != nil {
		return 0, nil, err
	}

	key := ""

	if body.ClientID != "" {
		var ok bool

		key, ok = decodePeerID(body.ClientID)
		if !ok {
			return 0, nil, invalid("err.bad_key", "clientId")
		}
	}

	out, err := p.trace(r.Context(), data.Object{keyClient: key, "ip": body.Destination, "policyRevision": body.PolicyRevision})

	return http.StatusOK, out, err
}

func (p *Panel) countryPresetV1(w http.ResponseWriter, r *http.Request) (int, any, error) {
	method := r.Method
	if method != http.MethodPost {
		return 0, nil, methodRequired(w, http.MethodPost)
	}

	body, err := v1Decode[struct {
		CountryCode string `json:"countryCode"`
		Apply       bool   `json:"apply"`
	}](w, r, 8<<10, true)
	if err != nil {
		return 0, nil, err
	}

	out, err := p.country(r.Context(), body.CountryCode, body.Apply)

	return http.StatusOK, out, err
}
