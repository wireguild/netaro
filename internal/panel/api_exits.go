package panel

import (
	"encoding/json"
	"net/http"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/web/etag"
)

type exitPatch struct {
	WarpTerms   *bool           `json:"warp_tos,omitempty"`
	Name        *string         `json:"name,omitempty"`
	Enabled     *bool           `json:"enabled,omitempty"`
	Fallback    *string         `json:"fallback,omitempty"`
	Config      json.RawMessage `json:"config,omitempty"`
	Kind        *string         `json:"kind,omitempty"`
	QuotaAction *string         `json:"quota_action,omitempty"`
	Quota       json.RawMessage `json:"quota_gb,omitempty"`
	RateDown    json.RawMessage `json:"rate_down,omitempty"`
	RateUp      json.RawMessage `json:"rate_up,omitempty"`
	LinkRX      json.RawMessage `json:"link_rx_mbps,omitempty"`
	LinkTX      json.RawMessage `json:"link_tx_mbps,omitempty"`
	Bind        *string         `json:"bind,omitempty"`
	QUIC        *bool           `json:"quic,omitempty"`
	Routing     *data.Object    `json:"routing,omitempty"`
	MakeDefault *bool           `json:"make_default,omitempty"`
}

func decodeExitPatch(w http.ResponseWriter, r *http.Request) (data.Object, error) {
	input, err := v1Decode[exitPatch](w, r, defaultAPIBodyLimit, true)
	if err != nil {
		return nil, err
	}

	if input.WarpTerms != nil && (r.Method != http.MethodPost || input.Kind == nil || *input.Kind != "warp") {
		return nil, invalid("err.bad_value", "warp_tos")
	}

	raw, err := json.Marshal(input)
	if err != nil {
		return nil, problem(http.StatusBadRequest, "err.bad_json")
	}

	body, err := data.DecodeObjectBytes(raw, 0)
	if err != nil || !patchNumbersInRange(body) {
		return nil, problem(http.StatusBadRequest, "err.bad_json")
	}

	if len(body) == 0 {
		return nil, invalid("err.bad_value", keyExit)
	}

	return body, nil
}

func (p *Panel) exitV1(w http.ResponseWriter, r *http.Request, id string) (int, any, error) {
	if !routeid.Valid(id) {
		return 0, nil, missing()
	}

	if r.Method == http.MethodGet {
		st := p.store.Snapshot()

		exit := data.Find(st[keyUpstreams], id)
		if exit == nil {
			return 0, nil, missing()
		}

		tag := exitTag(st, exit)
		delete(exit, keyConfig)
		exit[keyDefault] = data.Map(st[keyRouting])[keyDefault] == id
		exit[keyRevision] = tag

		return configurationV1(w, r, tag, exit)
	}

	if r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		return 0, nil, methodRequired(w, "GET, PATCH, DELETE")
	}

	preconditions := etag.ReadPreconditions(r.Header)
	if preconditions.IfMatch == "" {
		return 0, nil, problem(http.StatusPreconditionRequired, "err.revision_required")
	}

	body := data.Object{}

	method := r.Method
	if method == http.MethodPatch {
		var err error

		body, err = decodeExitPatch(w, r)
		if err != nil {
			return 0, nil, err
		}

		method = http.MethodPut
	} else if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return 0, nil, problem(http.StatusBadRequest, "err.bad_json")
	}

	out, err := p.updateExit(method, id, body, preconditions, "")

	return http.StatusOK, out, err
}

func (p *Panel) exitReplacementV1(w http.ResponseWriter, r *http.Request, id string) (int, any, error) {
	if !routeid.Valid(id) {
		return 0, nil, missing()
	}

	switch r.Method {
	case http.MethodGet:
		st := p.store.Snapshot()
		if data.Find(st[keyUpstreams], id) == nil {
			return 0, nil, missing()
		}

		return http.StatusOK, data.Object{
			keyRevision:  exitReplacementTag(st, id),
			"references": exitReferences(st, data.Rows(st[keyUpstreams]))[id],
		}, nil
	case http.MethodPost:
		body, err := v1Decode[struct {
			Replacement string `json:"replacementId"`
			Expected    string `json:"expectedRevision"`
		}](w, r, 8<<10, true)
		if err != nil {
			return 0, nil, err
		}

		if body.Expected == "" || body.Replacement == "" {
			return 0, nil, invalid("err.bad_value", "replacementId")
		}

		value, err := p.updateExit(http.MethodDelete, id, data.Object{"replace": body.Replacement}, etag.Preconditions{}, body.Expected)

		return http.StatusOK, value, err
	default:
		return 0, nil, methodRequired(w, "GET, POST")
	}
}

func (p *Panel) exitCollectionV1(w http.ResponseWriter, r *http.Request, base string) (int, any, error) {
	method := r.Method
	switch method {
	case http.MethodPost:
		body, err := decodeExitPatch(w, r)
		if err != nil {
			return 0, nil, err
		}

		var out any
		if body[keyKind] == "warp" {
			out, err = p.createWarpExit(r.Context(), body)
		} else {
			out, err = p.exitAPI(method, "", body)
		}

		if err != nil {
			return 0, nil, err
		}

		id := data.String(data.Map(out)["id"])
		w.Header().Set("Location", base+"/api/v1/exits/"+id+"/configuration")

		return http.StatusCreated, out, nil
	case http.MethodGet:
		return http.StatusOK, p.exitsView(r.Context()), nil
	default:
		return 0, nil, methodRequired(w, "GET, POST")
	}
}
