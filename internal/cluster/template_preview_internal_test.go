package cluster

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestTemplatePreviewComparesDefinitionsAndActiveRoutes(t *testing.T) {
	m, _ := commandMasterFixture(t)
	if err := m.changeControl(t.Context(), func(c *control) error {
		c.Nodes["target"] = Node{ID: "target", Name: "Other"}
		c.Configurations = map[string]json.RawMessage{
			monitoredRouter: json.RawMessage(`{"state":{
				"lists":[{"id":"a","kind":"url","source":"same","count":10},{"id":"b","name":"renamed"},{"id":"c"},{"id":"d","source":"new"},{"id":"e","kind":"manual"}],
				"routing":{"default":"z","rules":[{"outbound":"direct","balance":["z","present","a"],"balance_fb":"block","quota_action":"notify"},{"enabled":false,"outbound":"ignored"},{"outbound":"2001:db8::1","quota_action":"quota"}]}
			}}`),
			"target": json.RawMessage(`{"state":{
				"lists":[{"id":"a","kind":"url","source":"same","count":20,"checked":1},{"id":"b","name":"old"},{"id":"d","source":"old"},{"id":"e","kind":"domains"},{"id":"removed"}],
				"upstreams":[{"id":"present"}],"settings":{"out_hosts":["2001:db8::1"]}
			}}`),
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/?source="+monitoredRouter, nil)
	req.SetPathValue("id", "target")
	w := httptest.NewRecorder()
	m.previewNodeTemplate(w, req)
	var got, want map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("preview = %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal([]byte(`{"source":"Router","target":"Other","sourceLists":5,"targetLists":5,"sourceRules":3,"targetRules":0,"missingExits":["a","quota","z"],"listsAdded":1,"listsChanged":3,"listsRemoved":1,"policyChanged":true}`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("preview = %v, want %v", got, want)
	}
}
