package master

import (
	"net/http"
	"strconv"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/settings"
)

func (n *Master) savePreferences(r *http.Request, revision int64) error {
	f := r.PostForm.Get
	hours, e1 := strconv.ParseInt(f("hours"), 10, 64)
	limit, e2 := strconv.ParseInt(f("limit"), 10, 64)

	raw, e3 := strconv.ParseInt(f("raw"), 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || f("exits") != formYes && f("exits") != "no" {
		return domain.ErrInvalid
	}

	p := settings.Preferences{Revision: revision, ListHours: hours, DNSLimit: limit, RawHours: raw, ExitHistory: f("exits") == formYes}

	prior, err := nodestore.ReadPreferences(r.Context(), n.DB)
	if err != nil {
		return err
	}

	p.ListVersions = prior.ListVersions

	var net *settings.Network

	if f("channel") != "" {
		v, err := parseNetwork(r)
		if err != nil {
			return err
		}

		net = &v
	}

	return nodestore.WritePreferences(r.Context(), n.DB, p, net)
}

func (n *Master) saveListSchedule(r *http.Request, revision int64) error {
	p, err := nodestore.ReadPreferences(r.Context(), n.DB)
	if err != nil || p.Revision != revision {
		return domain.ErrInvalid
	}

	if raw := r.PostForm.Get("versions"); raw != "" {
		p.ListVersions, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return err
		}
	}

	p.ListHours, err = strconv.ParseInt(r.PostForm.Get("hours"), 10, 64)
	if err != nil {
		return domain.ErrInvalid
	}

	return nodestore.WritePreferences(r.Context(), n.DB, p, nil)
}
