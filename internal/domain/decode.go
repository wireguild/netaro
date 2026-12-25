package domain

import (
	"io"

	"github.com/wireguild/netaro/internal/boundedjson"
)

func DecodeMessage(r io.Reader, dst any) error {
	dec := boundedjson.NewDecoder(r)
	dec.DisallowUnknownFields()

	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}

	return nil
}
