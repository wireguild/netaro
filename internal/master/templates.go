package master

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/protection"
)

const templatesPath = "/console/templates"

type hostTemplate struct {
	Name     string
	Revision int
	Policy   protection.Policy
}

func (n *Master) templates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == http.MethodGet {
		rows, err := n.HostTemplates(ctx)
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}

		list, err := readList(rows, func(v *hostTemplate, row nodestore.TemplateRecord) error {
			v.Name, v.Revision = row.Name, row.Revision
			return json.Unmarshal(row.Body, &v.Policy)
		})
		if err != nil {
			http.Error(w, "invalid", 500)
			return
		}

		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(list)

		return
	}

	if r.Method != http.MethodPost || r.ParseForm() != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}

	if n.changeTemplate(r) != nil {
		http.Error(w, "invalid or stale", http.StatusConflict)
		return
	}

	w.WriteHeader(204)
}

func (n *Master) changeTemplate(r *http.Request) error {
	ctx := r.Context()
	f := r.PostForm.Get
	name := strings.TrimSpace(f("name"))

	rev, err := strconv.Atoi(f("revision"))
	if err != nil || rev < 0 || name == "" || len(name) > 120 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return domain.ErrInvalid
	}

	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}

	defer func() { _ = tx.Rollback() }()

	var body []byte

	switch f("action") {
	case saveAction:
		var p protection.Policy
		if json.Unmarshal([]byte(f("policy")), &p) != nil || p.Validate() != nil {
			return domain.ErrInvalid
		}

		if _, bad := p.ShadowedRule(time.Now().Unix()); bad {
			return domain.ErrInvalid
		}

		p.DenyVPN = nil
		p.DenyPanel = nil

		body, err = json.Marshal(p)
		if err != nil {
			return err
		}
	case removeAction:
	default:
		return domain.ErrInvalid
	}

	if err = nodestore.ChangeTemplate(name, rev, body).Apply(ctx, tx); err != nil {
		return err
	}

	return commitChanges(tx, "", []Change{{Action: "template." + f("action"), Resource: domain.Resource{ID: name}}})
}
