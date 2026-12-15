package auth

import (
	"errors"
	"os"
	"strings"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/store"
)

const templatesFile = "protection-templates.json"

// Template associates a named protection policy with its assigned gateways.
type Template struct {
	Name     string
	Policy   protection.Policy
	Gateways []string
}

// Templates holds the protection templates and their shared revision.
type Templates struct {
	Items    []Template
	Revision string
}

// Templates reads the stored protection templates or returns an empty collection if none
// have been saved.
func (a *Service) Templates() (Templates, error) {
	t := Templates{Revision: "initial", Items: []Template{}}

	err := (store.Runtime{DB: a.db, Dir: a.dir}).ReadJSON(templatesFile, &t)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}

	return t, err
}

// SaveTemplates validates and replaces the templates if their revision is current.
func (a *Service) SaveTemplates(t Templates, remote string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	old, err := a.Templates()
	if err != nil {
		return err
	}

	if old.Revision != t.Revision || len(t.Items) > 32 {
		return ErrUnauthorized
	}

	names := map[string]bool{}

	for i := range t.Items {
		v := &t.Items[i]

		v.Name = strings.TrimSpace(v.Name)
		if v.Name == "" || len(v.Name) > 128 || names[v.Name] || len(v.Gateways) > 256 || v.Policy.Validate() != nil {
			return ErrUnauthorized
		}

		names[v.Name] = true
		v.Policy.Profiles = nil
		v.Policy.Access = nil
	}

	t.Revision = data.Token(12)
	if err := (store.Runtime{DB: a.db, Dir: a.dir}).WriteJSON(templatesFile, t); err != nil {
		return err
	}

	a.Audit(SecurityEvent{Kind: "templates_changed", IP: remote})

	return nil
}
