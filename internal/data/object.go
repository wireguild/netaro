package data

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// DecodeObjectBytes decodes one object directly from an in-memory buffer.
// The size hint only preallocates the root map. Preserve json.Number, as in Decode.
func DecodeObjectBytes(raw []byte, sizeHint int) (Object, error) {
	return decodeObjectBytes(raw, sizeHint, true)
}

// DecodeFloatObjectBytes decodes an object using float64 numbers, like json.Unmarshal.
func DecodeFloatObjectBytes(raw []byte) (Object, error) {
	return decodeObjectBytes(raw, 0, false)
}

func decodeObjectBytes(raw []byte, sizeHint int, useNumber bool) (Object, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(raw), json.DefaultOptionsV1())

	token, err := d.ReadToken()
	if err != nil {
		return nil, err
	}

	if token.Kind() != '{' {
		return nil, errors.New("expected a JSON object")
	}

	obj, err := readObject(d, sizeHint, useNumber)
	if err != nil {
		return nil, err
	}

	if _, err := d.ReadToken(); err == nil {
		return nil, errors.New("unexpected data after JSON object")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read after JSON object: %w", err)
	}

	return obj, nil
}

func readObject(d *jsontext.Decoder, size int, useNumber bool) (Object, error) {
	obj := make(Object, size)

	for {
		field, err := d.ReadToken()
		if err != nil {
			return nil, err
		}

		if field.Kind() == '}' {
			return obj, nil
		}

		name := field.String()

		value, err := readValue(d, useNumber)
		if err != nil {
			return nil, err
		}

		obj[name] = value
	}
}

func readValue(d *jsontext.Decoder, useNumber bool) (any, error) {
	value, err := d.ReadToken()
	if err != nil {
		return nil, err
	}

	switch value.Kind() {
	case '{':
		return readObject(d, 0, useNumber)
	case '[':
		items := []any{}

		for d.PeekKind() != ']' {
			item, err := readValue(d, useNumber)
			if err != nil {
				return nil, err
			}

			items = append(items, item)
		}

		_, err := d.ReadToken()

		return items, err
	case '0':
		if useNumber {
			return json.Number(value.String()), nil
		}

		return strconv.ParseFloat(value.String(), 64)
	case '"':
		return value.String(), nil
	case 't', 'f':
		return value.Bool(), nil
	case 'n':
		return nil, nil
	default:
		return nil, errors.New("expected JSON value")
	}
}
