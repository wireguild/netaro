package state

import "hash/maphash"

// Keep the original position map immutable. Only misses consult this sparse
// directory of keys inserted since the last full build. An insertion copies
// two arrays of 64 pointers and prepends one immutable collision entry.
type addedPositions struct {
	seed  maphash.Seed
	count int
	rows  [64]*positionRow
}

type positionRow [64]*positionEntry

type positionEntry struct {
	key  string
	pos  int
	next *positionEntry
}

func (a *addedPositions) bucket(key string) (int, int) {
	h := maphash.String(a.seed, key)
	return int(h >> 6 & 63), int(h & 63)
}

func (a *addedPositions) lookup(key string) (int, bool) {
	if a == nil {
		return 0, false
	}

	i, j := a.bucket(key)

	row := a.rows[i]
	if row != nil {
		for e := row[j]; e != nil; e = e.next {
			if e.key == key {
				return e.pos, true
			}
		}
	}

	return 0, false
}

func (a *addedPositions) insert(key string, base int) (*addedPositions, int) {
	var next addedPositions
	if a == nil {
		next.seed = maphash.MakeSeed()
	} else {
		next = *a
	}

	i, j := next.bucket(key)

	var row positionRow
	if next.rows[i] != nil {
		row = *next.rows[i]
	}

	pos := base + next.count
	row[j] = &positionEntry{key: key, pos: pos, next: row[j]}
	next.rows[i] = &row
	next.count++

	return &next, pos
}
