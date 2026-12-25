package master

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

func TestAggregateSkipsInvalidReadingsBeforeLoadingLimits(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(t.Context(), `INSERT INTO gateways(id,expires,peer,revision) VALUES(x'018f0000000070008000670000000000',0,x'01',2);
 INSERT INTO users(id) VALUES(x'018f0000000070008000610000000000');
 INSERT INTO resources(id,gateway,kind,generation,config,owner) VALUES(x'018f0000000070008000700000000000',x'018f0000000070008000670000000000','profile',1,x'a0',NULL); ALTER TABLE resources RENAME COLUMN owner TO unavailable;`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	h := syncwire.Hello{ID: fixtureGID, Epoch: 1, Totals: []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAID), Month: now.Format("2006-01"), Seq: 1, At: now.Unix(), Revision: 1}}}
	grants, accepted, err := Aggregate(tx, h, now)
	if err != nil || len(grants) != 0 || len(accepted) != 0 {
		t.Fatal(grants, accepted, err)
	}
}

func TestGatewayLimitsSmallBatch(t *testing.T) {
	n := testPanel(t)
	tx, err := n.DB.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(t.Context(), `INSERT INTO gateways(id,expires) VALUES(x'018f0000000070008000670000000000',0);
 INSERT INTO users(id,global_limit) VALUES(x'018f0000000070008000610000000000',10),(x'018f0000000070008000620000000000',20),(x'018f0000000070008000630000000000',30);
 INSERT INTO resources(id,gateway,kind,generation,config,owner,deleted) VALUES
 (x'018f0000000070008000706100000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000610000000000',NULL),
 (x'018f0000000070008000706200000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000620000000000',1),
 (x'018f0000000070008000706300000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000630000000000',NULL);`)
	if err != nil {
		t.Fatal(err)
	}
	totals := []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAID)}, {Owner: syncwire.OwnerID(fixtureBID)}, {Owner: syncwire.OwnerID(fixtureAID)}, {Owner: syncwire.OwnerID(fixtureAbsentID)}}
	for i := 1; i <= len(totals); i++ {
		limits, err := gatewayLimits(tx, fixtureGID, totals[:i])
		if err != nil || len(limits) != min(i, 2) || limits[fixtureAID] != (nodestore.OwnerLimit{Limit: 10, Active: true}) || i > 1 && limits[fixtureBID] != (nodestore.OwnerLimit{Limit: 20}) {
			t.Fatal(i, limits, err)
		}
	}
}

func TestAggregateRejectsOverflowAfterCounterReset(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO gateways(id,expires,peer) VALUES(x'018f0000000070008000670000000000',0,x'01');
 INSERT INTO users(id) VALUES(x'018f0000000070008000610000000000');
 INSERT INTO resources(id,gateway,kind,generation,config,owner) VALUES(x'018f0000000070008000706100000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000610000000000');`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, value := range []int64{math.MaxInt64 - 1, 0, 2, 1} {
		h := syncwire.Hello{ID: fixtureGID, Epoch: 1, Totals: []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAID), Month: now.Format("2006-01"), Seq: int64(i + 1), At: now.Unix(), Bytes: value}}}
		_, accepted, err := Aggregate(tx, h, now)
		if err != nil || (len(accepted) == 1) != (i != 2) {
			t.Fatalf("step %d: accepted %v, error %v", i, accepted, err)
		}
	}
	var total, seq int64
	var kind string
	if err := tx.QueryRowContext(ctx, "SELECT bytes,typeof(bytes),seq FROM totals").Scan(&total, &kind, &seq); err != nil || kind != "integer" || total != math.MaxInt64 || seq != 4 {
		t.Fatal(total, kind, seq, err)
	}
}

func TestAggregateAcrossGatewaysBeyondInt64(t *testing.T) {
	n := testPanel(t)
	ctx := t.Context()
	tx, err := n.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	month := now.Format("2006-01")
	_, err = tx.ExecContext(ctx, `INSERT INTO gateways(id,expires,peer) VALUES(x'018f0000000070008000670000000000',0,x'01');
INSERT INTO users(id,global_limit) VALUES(x'018f0000000070008000610000000000',9223372036854775807),(x'018f0000000070008000620000000000',10);
INSERT INTO resources(id,gateway,kind,generation,config,owner) VALUES(x'018f0000000070008000700000000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000610000000000'),(x'018f0000000070008000710000000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000620000000000');
INSERT INTO resources(id,gateway,kind,generation,config,owner,deleted) VALUES(x'018f00000000700080006f6c64000000',x'018f0000000070008000670000000000','profile',1,x'a0',x'018f0000000070008000610000000000',1);`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO totals VALUES(x'018f0000000070008000610000000000',x'018f00000000700080006f7468657200',?,1,9223372036854775805,0,0,9223372036854775805)", month); err != nil {
		t.Fatal(err)
	}
	for i, bytes := range []int64{1, 2, 3} {
		h := syncwire.Hello{ID: fixtureGID, Epoch: 1, Totals: []syncwire.Total{{Owner: syncwire.OwnerID(fixtureAID), Month: month, Seq: int64(i + 1), Bytes: bytes, At: now.Unix()}, {Owner: syncwire.OwnerID(fixtureBID), Month: month, Seq: int64(i + 1), Bytes: 1, At: now.Unix()}}}
		grants, accepted, err := Aggregate(tx, h, now)
		if err != nil || len(accepted) != 2 || len(grants) < 1 || grants[len(grants)-1].Owner != syncwire.OwnerID(fixtureBID) || (len(grants) == 2) != (i == 0) {
			t.Fatalf("step %d grants %v accepted %v err %v", i, grants, accepted, err)
		}
		denied, err := Denials(tx, fixtureGID, now)
		if err != nil || len(denied) != min(i, 1) || i > 0 && denied[0] != syncwire.OwnerID(fixtureAID) {
			t.Fatalf("step %d denials %v err %v", i, denied, err)
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO totals VALUES(x'018f0000000070008000620000000000',x'018f00000000700080006f7468657200',?,1,10,0,0,10)", month); err != nil {
		t.Fatal(err)
	}
	view := View{ID: fixtureOtherID}
	if err := readSummary(tx, &view); err != nil || view.summary.MonthBytes != nil {
		t.Fatal(view.summary, err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	usage, err := n.monthlyUsage(fixtureAID)
	if err != nil || !strings.Contains(usage, "9223372036854775808") {
		t.Fatal(usage, err)
	}
	watch := botWatch{Summary: notices{}}
	n.monthlyReport(ctx, botSettings{}, &watch, month, monthlyStats{})
	if text := watch.Summary[notice("month/"+month)].Text; !strings.Contains(text, "8589934592.00") {
		t.Fatal(text)
	}
	if notices := n.limitNotices(ctx, botSettings{}, fixtureAID, "42", now); len(notices) != 1 {
		t.Fatal(notices)
	}
}
