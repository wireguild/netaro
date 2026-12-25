package master

import (
	"context"
	"database/sql"
	"strings"
	"unicode"
	"unicode/utf8"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
)

func saveName(tx *sql.Tx, id uuid.UUID, name string) error {
	if name == "" {
		return nil
	}

	if !validName(name) {
		return domain.ErrInvalid
	}

	_, err := nodestore.SaveObjectName(context.Background(), tx, id, name)

	return err
}

func validName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 64 && strings.IndexFunc(name, unicode.IsControl) < 0
}

func viewNames(tx *sql.Tx, gateway uuid.UUID, devices bool) (map[uuid.UUID]string, error) {
	rows, err := nodestore.ObjectNames(context.Background(), tx, gateway, devices)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	names := map[uuid.UUID]string{}

	for rows.Next() {
		row, readErr := rows.Read()
		if readErr != nil {
			return nil, readErr
		}

		id, label := row.ID, row.Label

		names[id] = label
	}

	return names, rows.Err()
}
