package cluster

import (
	"encoding/json"
	"net/http"

	"github.com/wireguild/netaro/internal/cluster/nodetemplate"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

func (m *Master) previewNodeTemplate(w http.ResponseWriter, r *http.Request) {
	source, target := r.URL.Query().Get("source"), r.PathValue("id")
	ctx := r.Context()

	state, err := m.readSyncControl(ctx)
	if err != nil {
		clusterError(w, err)
		return
	}

	if source == target || !state.permitsNode(source) || !state.permitsNode(target) {
		httpserver.WriteError(w, http.StatusBadRequest, "cluster.template_gateways", "", nil)
		return
	}

	decode := func(id string) (data.Object, bool) {
		var captured struct {
			State data.Object `json:"state"`
		}

		raw := state.Configurations[id]
		ok := len(raw) != 0 && json.Unmarshal(raw, &captured) == nil

		return captured.State, ok
	}
	from, sourceOK := decode(source)

	to, targetOK := decode(target)
	if !sourceOK || !targetOK || from == nil || to == nil {
		httpserver.WriteError(w, http.StatusConflict, "cluster.template_unavailable", "", nil)
		return
	}

	preview := nodetemplate.Compare(from, to)
	preview["source"], preview["target"] = state.Nodes[source].Name, state.Nodes[target].Name
	writeJSON(w, http.StatusOK, preview)
}
