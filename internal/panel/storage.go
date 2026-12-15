package panel

import "github.com/wireguild/netaro/internal/store"

func (p *Panel) documents() store.PanelDocuments {
	return store.PanelDocuments{Dir: p.cfg.DataDir, DB: p.db}
}

func (p *Panel) runtimeStorage() store.Runtime { return store.Runtime{Dir: p.cfg.DataDir, DB: p.db} }
