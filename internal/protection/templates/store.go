// Package templates stores revisioned protection policies shared by gateways.
package templates

import (
	"errors"
	"os"
	"strings"
	"sync"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/protection"
	"github.com/wireguild/netaro/internal/store"
)

// Document is the runtime key preserved when upgrading a local gateway.
const Document = "protection-templates.json"

// Template associates a named protection policy with its assigned gateways.
type Template struct {
	Name     string
	Policy   protection.Policy
	Gateways []string
}

// Collection holds the protection templates and their shared revision.
type Collection struct {
	Items    []Template
	Revision string
}

// Store serializes revision checks and writes for one panel or master.
type Store struct {
	runtime store.Runtime
	mu      sync.Mutex
}

// New opens the template collection in the supplied runtime.
func New(runtime store.Runtime) *Store { return &Store{runtime: runtime} }

// Load reads the stored protection templates or returns an empty collection if none
// have been saved.
func (s *Store) Load() (Collection, error) {
	t := Collection{Revision: "initial", Items: []Template{}}

	err := s.runtime.ReadJSON(Document, &t)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}

	return t, err
}

// Save validates and replaces the templates if their revision is current.
func (s *Store) Save(t Collection) error {
	const (
		maxTemplates           = 32
		maxNameBytes           = 128
		maxGatewaysPerTemplate = 256
	)

	s.mu.Lock()
	defer s.mu.Unlock()

	old, err := s.Load()
	if err != nil {
		return err
	}

	if old.Revision != t.Revision || len(t.Items) > maxTemplates {
		return errors.New("outdated revision or too many templates")
	}

	names := map[string]bool{}

	for i := range t.Items {
		v := &t.Items[i]

		v.Name = strings.TrimSpace(v.Name)
		if v.Name == "" || len(v.Name) > maxNameBytes || names[v.Name] || len(v.Gateways) > maxGatewaysPerTemplate || v.Policy.Validate() != nil {
			return errors.New("invalid protection template")
		}

		names[v.Name] = true
		v.Policy.Profiles = nil
		v.Policy.Access = nil
	}

	t.Revision = data.Token(12)

	return s.runtime.WriteJSON(Document, t)
}
