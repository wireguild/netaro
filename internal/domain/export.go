package domain

import "uuid"

func (p Resource) CurrentProfile(now int64) bool {
	return p.Kind == KindProfile && !p.Disabled && (p.Expires == 0 || p.Expires > now)
}

func (p Resource) Exportable(index map[uuid.UUID]Resource, now int64) bool {
	return p.CurrentProfile(now) && p.Enabled(index)
}

func (st Status) ProfileReady(p Resource) bool {
	return st.ID == p.ID && st.State == StateRunning && st.Applied == p.Generation && st.Problem == "" && st.Blocked == ""
}
