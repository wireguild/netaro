package nodestore

import "testing"

func TestReadBaselinesRestoresEachSource(t *testing.T) {
	n := inventoryStore(t)
	tx, err := n.BeginAccounting()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	batch := make([]AccountingRecord, 2)
	if err := batch[0].Bind("", fixtureProfileID, fixtureUID); err != nil {
		t.Fatal(err)
	}
	if err := batch[1].Bind("new-source", fixtureProfileID, fixtureUID); err != nil {
		t.Fatal(err)
	}
	want := Sample{RX: 42, TX: 10, Observed: 100, Epoch: 2, Started: "process", Uncertain: true, Missing: true}
	batch[0].Sample = want
	if err := tx.RecordBatch("2026-01", batch[:1]); err != nil {
		t.Fatal(err)
	}
	batch[0].Sample, batch[1].Sample = Sample{}, want
	if err := tx.ReadBaselines(batch); err != nil {
		t.Fatal(err)
	}
	if got := batch[0].Sample; got != want {
		t.Errorf("stored source: got %+v, want %+v", got, want)
	}
	if got := batch[1].Sample; got != (Sample{}) {
		t.Errorf("new source inherited stale baseline: %+v", got)
	}
}
