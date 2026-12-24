package domain

import (
	"encoding/binary"
	"strconv"
)

func TableID(id string) string {
	return strconv.Itoa(int(binary.BigEndian.Uint32(Digest([]byte(id))[:4])&0xffffff) + 100000)
}
