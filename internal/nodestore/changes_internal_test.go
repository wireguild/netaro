package nodestore

import (
	"database/sql/driver"
	"errors"
	"testing"
)

func TestInsertConflictOnlyOnZeroRows(t *testing.T) {
	if err := checkAffectedRow(driver.ResultNoRows, ErrProfileExists); err == nil || errors.Is(err, ErrProfileExists) {
		t.Fatalf("driver error lost: %v", err)
	}
	if err := checkAffectedRow(driver.RowsAffected(0), ErrProfileExists); !errors.Is(err, ErrProfileExists) {
		t.Fatal(err)
	}
	if err := checkAffectedRow(driver.RowsAffected(1), ErrUserNameTaken); err != nil {
		t.Fatal(err)
	}
}
