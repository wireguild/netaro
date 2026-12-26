package nodestore

import (
	"encoding/binary"
	"math"
	"unsafe"
	"uuid"

	"github.com/fxamacker/cbor/v2"

	"github.com/wireguild/netaro/internal/domain"
)

// A compact profile starts with a format byte distinct from a CBOR map.
// Other resources, including profiles with extra fields, use named CBOR fields.
const profileV2 = 2

func resourceConfig(v domain.Resource) ([]byte, error) {
	if !v.PlainProfile() {
		return cbor.Marshal(&v)
	}

	flags := byte(0)
	if v.Disabled {
		flags |= 1
	}

	if v.Suspended {
		flags |= 2
	}

	if v.PanelAccess {
		flags |= 4
	}

	fields := [...]string{v.Address, v.Address6, v.Inbound}

	size := 32 + 5*16
	for _, s := range fields {
		size += len(s)
	}

	data := make([]byte, 0, size)

	data = append(data, profileV2, flags)
	for _, id := range [...]uuid.UUID{v.ID, v.Instance, v.Policy, v.Device, v.Owner} {
		data = append(data, id[:]...)
	}

	for _, n := range [...]int64{int64(v.Generation), int64(v.KeyGeneration), v.Quota, v.Expires, v.Global} {
		data = binary.AppendVarint(data, n)
	}

	for _, s := range fields {
		data = binary.AppendUvarint(data, uint64(len(s)))
		data = append(data, s...)
	}

	return data, nil
}

// DecodeResource copies borrowed driver buffers before retaining any strings.
func DecodeResource(raw []byte, dst *domain.Resource) error {
	return DecodeConfig(string(raw), dst)
}

// DecodeConfig borrows an immutable string owned by the caller. Varint and
// CBOR decoders only read it. Profile strings share its backing storage.
func DecodeConfig(raw string, dst *domain.Resource) error {
	if len(raw) == 0 {
		return domain.ErrInvalid
	}

	data := unsafe.Slice(unsafe.StringData(raw), len(raw))
	if data[0]>>5 == 5 {
		*dst = domain.Resource{}
		return cbor.Unmarshal(data, dst)
	}

	if len(data) < 82 || data[0] != profileV2 || data[1] > 7 {
		return domain.ErrInvalid
	}

	flags := data[1]
	keys := data[2:82]
	data = data[82:]

	var numbers [5]int64
	for i := range numbers {
		n, k := binary.Varint(data)
		if k <= 0 {
			return domain.ErrInvalid
		}

		numbers[i] = n
		data = data[k:]
	}

	var fields [3]string
	for i := range fields {
		size, k := binary.Uvarint(data)
		if k <= 0 || size > math.MaxInt || int(size) > len(data)-k {
			return domain.ErrInvalid
		}

		start := len(raw) - len(data) + k
		fields[i] = raw[start : start+int(size)]
		data = data[k+int(size):]
	}

	if len(data) != 0 || int64(int(numbers[0])) != numbers[0] || int64(int(numbers[1])) != numbers[1] {
		return domain.ErrInvalid
	}

	*dst = domain.Resource{
		ID: uuid.UUID(keys), Kind: domain.KindProfile, Generation: int(numbers[0]), Disabled: flags&1 != 0, Address: fields[0], Address6: fields[1],
		Inbound: fields[2], Instance: uuid.UUID(keys[16:]), Policy: uuid.UUID(keys[32:]), Device: uuid.UUID(keys[48:]), Owner: uuid.UUID(keys[64:]), KeyGeneration: int(numbers[1]), Suspended: flags&2 != 0, PanelAccess: flags&4 != 0, Quota: numbers[2], Expires: numbers[3], Global: numbers[4],
	}

	return nil
}

// These fields remain queryable after the live profiles row is removed.
func resourceFields(v *domain.Resource) (owner, device, instance, address, address6, endpoint any) {
	if v.Kind == domain.KindProfile {
		return IDKey(v.Owner), IDKey(v.Device), IDKey(v.Instance), v.Address, v.Address6, nil
	}

	if v.Kind == domain.ExitSOCKS && !v.ImportedProfile {
		endpoint = v.Endpoint
	}

	return
}
