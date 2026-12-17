package cluster

import (
	"net/http"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

type userSummary struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DeviceCount  int    `json:"deviceCount"`
	ProfileCount int    `json:"profileCount"`
}

func (m *Master) userRoutes(handlePanel func(string, http.HandlerFunc)) {
	handlePanel("GET /api/v1/cluster/users", m.admin(m.listUsers))
	handlePanel("GET /api/v1/cluster/users/{id}", m.admin(m.userDetails))
	handlePanel("POST /api/v1/cluster/users", m.admin(m.createUser))
	handlePanel("DELETE /api/v1/cluster/users/{id}", m.admin(m.deleteUser))
	handlePanel("GET /users/{id}", m.settings())
	handlePanel("POST /api/v1/cluster/users/{id}/devices", m.admin(m.createDevice))
	handlePanel("POST /api/v1/cluster/users/{id}/profile-grants", m.admin(m.grantProfile))
	handlePanel("POST /api/v1/cluster/users/{id}/profile-revocations", m.admin(m.revokeProfiles))
	handlePanel("POST /api/v1/cluster/users/{id}/profile-links", m.admin(m.shareProfiles))
}

func (m *Master) listUsers(w http.ResponseWriter, r *http.Request) {
	state, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	users := make([]userSummary, 0, len(state.Users))
	for _, user := range state.Users {
		if user.DeletedAt != 0 {
			continue
		}

		count := 0

		for _, device := range user.Devices {
			for _, profile := range device.Profiles {
				if !profile.Revoked {
					count++
				}
			}
		}

		users = append(users, userSummary{ID: user.ID, Name: user.Name, DeviceCount: len(user.Devices), ProfileCount: count})
	}

	slices.SortFunc(users, func(a, b userSummary) int {
		if a.Name == b.Name {
			return strings.Compare(a.ID, b.ID)
		}

		return strings.Compare(a.Name, b.Name)
	})
	writeJSON(w, http.StatusOK, data.Object{keyItems: users})
}

func (m *Master) userDetails(w http.ResponseWriter, r *http.Request) {
	state, err := m.readSyncControl(r.Context())
	if err != nil {
		clusterAPIError(w, err)
		return
	}

	user, ok := state.Users[r.PathValue("id")]
	if !ok || user.DeletedAt != 0 {
		httpserver.WriteError(w, http.StatusNotFound, "err.not_found", "", nil)
		return
	}

	devices := make([]data.Object, 0, len(user.Devices))
	for id, device := range user.Devices {
		profiles := make([]data.Object, 0, len(device.Profiles))
		for node, profile := range device.Profiles {
			details, err := m.profileDetails(r.Context(), state, node, profile)
			if err != nil {
				clusterAPIError(w, err)
				return
			}

			profiles = append(profiles, details)
		}

		slices.SortFunc(profiles, func(a, b data.Object) int {
			return strings.Compare(data.String(a[keyNode]), data.String(b[keyNode]))
		})
		devices = append(devices, data.Object{"id": id, keyName: device.Name, "profiles": profiles})
	}

	slices.SortFunc(devices, func(a, b data.Object) int {
		return strings.Compare(data.String(a["id"]), data.String(b["id"]))
	})
	writeJSON(w, http.StatusOK, data.Object{"id": user.ID, keyName: user.Name, "devices": devices})
}

func (m *Master) createUser(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Name string `json:"name"`
	}](w, r)
	if !ok {
		return
	}

	if !safeLabel(body.Name) {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", keyName, nil)
		return
	}

	user := User{ID: data.Token(16), Name: body.Name, Devices: map[string]Device{}}

	if err := m.changeControl(r.Context(), func(c *control) error {
		if c.Users == nil {
			c.Users = map[string]User{}
		}

		c.Users[user.ID] = user

		return nil
	}); err != nil {
		clusterAPIError(w, err)
		return
	}

	location := m.panelBase + "/users/" + user.ID
	w.Header().Set("Location", location)
	writeJSON(w, http.StatusCreated, data.Object{"id": user.ID, "location": location})
}

func (m *Master) createDevice(w http.ResponseWriter, r *http.Request) {
	body, ok := clusterInput[struct {
		Name string `json:"name"`
	}](w, r)
	if !ok {
		return
	}

	if !safeLabel(body.Name) {
		httpserver.WriteError(w, http.StatusBadRequest, "err.bad_value", keyName, nil)
		return
	}

	id, deviceID := r.PathValue("id"), data.Token(16)
	if err := m.changeControl(r.Context(), func(c *control) error {
		u, ok := c.Users[id]
		if !ok || u.DeletedAt != 0 {
			return ErrAction
		}

		if u.Devices == nil {
			u.Devices = make(map[string]Device)
			c.Users[id] = u
		}

		u.Devices[deviceID] = Device{Name: body.Name, Profiles: map[string]Profile{}}

		return nil
	}); err != nil {
		clusterAPIError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, data.Object{"ok": true, "id": deviceID})
}
