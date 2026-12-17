package ui

import (
	"net/http"

	"github.com/wireguild/netaro/internal/web/httpserver"
)

// ProfileLink identifies one downloadable gateway profile.
type ProfileLink struct{ Name, URL string }

// ProfilesView contains the display data for a shared bundle.
type ProfilesView struct {
	Links     []ProfileLink
	Expires   string
	ExpiresAt string
	Status    int
}

// RenderProfiles writes the profile download page or its localized error page.
func RenderProfiles(w http.ResponseWriter, view ProfilesView) {
	bundleTemplate, err := ProfilesTemplate()
	if err != nil {
		http.Error(w, "Profiles temporarily unavailable · Профили временно недоступны · 配置文件暂时不可用", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", httpserver.HTMLContentType)

	if view.Status != 0 {
		w.WriteHeader(view.Status)
	}

	_ = bundleTemplate.Execute(w, view)
}
