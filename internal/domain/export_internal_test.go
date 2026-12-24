package domain

import "testing"

func TestPanelProfileState(t *testing.T) {
	p := Resource{Kind: KindProfile, ID: "client", Generation: 2}
	st := Status{ID: p.ID, Generation: 2, Applied: 2, State: StateStopped}
	if st.ProfileReady(p) {
		t.Fatal("stopped profile available for download")
	}
	st.State = StateRunning
	if !st.ProfileReady(p) {
		t.Fatal("running profile unavailable")
	}
}
