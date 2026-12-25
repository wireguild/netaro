package domain

import (
	"encoding/binary"
	"strconv"
	"uuid"
)

func TableID(id uuid.UUID) string {
	return strconv.Itoa(int(binary.BigEndian.Uint32(Digest(id[:])[:4])&0xffffff) + 100000)
}
