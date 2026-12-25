package domain

import (
	"testing"
	"uuid"
)

func TestPanelProfileState(t *testing.T) {
	p := Resource{Kind: KindProfile, ID: uuid.MustParse("018f0000-0000-7000-8000-0426edc5034c"), Generation: 2}
	st := Status{ID: p.ID, Generation: 2, Applied: 2, State: StateStopped}
	if st.ProfileReady(p) {
		t.Fatal("stopped profile available for download")
	}
	st.State = StateRunning
	if !st.ProfileReady(p) {
		t.Fatal("running profile unavailable")
	}
}
