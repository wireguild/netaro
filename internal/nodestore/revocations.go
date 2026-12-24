package nodestore

import (
	"context"
	"database/sql"

	"github.com/wireguild/netaro/internal/domain"
)

func RevokeProfile(tx *sql.Tx, gateway string, profile domain.Resource) error {
	if err := SetInheritedBlock(tx, profile.ID, false); err != nil {
		return err
	}

	if _, err := tx.ExecContext(context.Background(), "DELETE FROM profile_pauses WHERE id=?", profile.ID); err != nil {
		return err
	}

	_, err := tx.ExecContext(context.Background(), "INSERT INTO profile_revocations(id,gateway,instance) VALUES(?,?,?)", profile.ID, gateway, profile.Instance)

	return err
}

// ConfirmRevocations runs only after Delivery validates the epoch, revision
// and every generation. Other resources may still be converging.
func ConfirmRevocations(tx *sql.Tx, gateway string, report *domain.Report) error {
	ctx := context.Background()

	rows, err := tx.QueryContext(ctx, `SELECT p.id FROM profile_revocations p JOIN resources r ON r.id=p.id
 LEFT JOIN inherited_blocks b ON b.id=p.id
 WHERE p.gateway=? AND p.released IS NULL AND r.deleted IS NULL AND b.id IS NULL
 AND json_extract(r.config,'$.Disabled')`, gateway)
	if err != nil {
		return err
	}
	defer rows.Close()

	pending := map[string]bool{}

	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return err
		}

		pending[id] = true
	}

	if err = rows.Err(); err != nil || len(pending) == 0 {
		return err
	}

	for _, id := range report.FailedDeletes {
		delete(pending, id)
	}

	for _, st := range report.Status {
		if !pending[st.ID] || st.State != domain.StateStopped || st.Applied != st.Generation || st.Problem != "" || st.Blocked != "" || st.Missing {
			continue
		}

		if _, err = tx.ExecContext(ctx, "UPDATE profile_revocations SET released=? WHERE id=?", report.Revision, st.ID); err != nil {
			return err
		}

		// Keep the resource and its traffic history, but free the device/server pair.
		if _, err = tx.ExecContext(ctx, "DELETE FROM profiles WHERE id=?", st.ID); err != nil {
			return err
		}
	}

	return nil
}

func ReleasedProfiles(tx *sql.Tx, gateway string) ([]domain.Resource, error) {
	const archived = " AND id IN (SELECT id FROM profile_revocations WHERE gateway=?1 AND released IS NOT NULL)"

	s, err := readResources(tx, gateway, resourceCount+archived, resourceConfigs+archived+" ORDER BY id")

	return s.Items, err
}

func SetProfilePause(tx *sql.Tx, id string, paused bool) error {
	query := "DELETE FROM profile_pauses WHERE id=?"
	if paused {
		query = "INSERT INTO profile_pauses(id) VALUES(?)"
	}

	result, err := tx.ExecContext(context.Background(), query, id)
	if err != nil {
		return err
	}

	return requireOne(result)
}

type ProfileRestrictions struct {
	Paused    map[string]bool `json:",omitempty"`
	Revoking  map[string]bool `json:",omitempty"`
	Inherited map[string]bool `json:",omitempty"`
}

func ProfileBlocks(tx *sql.Tx, gateway string) (ProfileRestrictions, error) {
	var result ProfileRestrictions

	rows, err := tx.QueryContext(context.Background(), `SELECT p.id,b.id IS NOT NULL,v.id IS NOT NULL,i.id IS NOT NULL FROM profiles p
 LEFT JOIN profile_pauses b ON b.id=p.id LEFT JOIN profile_revocations v ON v.id=p.id
 LEFT JOIN inherited_blocks i ON i.id=p.id
 WHERE p.gateway=? AND (b.id IS NOT NULL OR v.id IS NOT NULL OR i.id IS NOT NULL)`, gateway)
	if err != nil {
		return result, err
	}
	defer rows.Close()

	result.Paused = map[string]bool{}
	result.Revoking = map[string]bool{}
	result.Inherited = map[string]bool{}

	for rows.Next() {
		var (
			id                          string
			paused, revoking, inherited bool
		)
		if err = rows.Scan(&id, &paused, &revoking, &inherited); err != nil {
			return result, err
		}

		if paused {
			result.Paused[id] = true
		}

		if revoking {
			result.Revoking[id] = true
		}

		if inherited {
			result.Inherited[id] = true
		}
	}

	return result, rows.Err()
}

func Archived(tx *sql.Tx, id string) (bool, error) {
	var archived bool

	err := tx.QueryRowContext(context.Background(), "SELECT EXISTS(SELECT 1 FROM profile_revocations WHERE id=? AND released IS NOT NULL)", id).Scan(&archived)

	return archived, err
}
