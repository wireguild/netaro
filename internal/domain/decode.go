package domain

import (
	"encoding/json"
	"io"
)

func DecodeMessage(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()

	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}

	return nil
}
