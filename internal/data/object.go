package data

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
)

// DecodeObjectBytes decodes one object directly from an in-memory buffer.
// The size hint only preallocates the root map. Preserve json.Number, as in Decode.
func DecodeObjectBytes(raw []byte, sizeHint int) (Object, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(raw), json.DefaultOptionsV1())

	token, err := d.ReadToken()
	if err != nil {
		return nil, err
	}

	if token.Kind() != '{' {
		return nil, errors.New("expected a JSON object")
	}

	obj, err := readObject(d, sizeHint)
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

func readObject(d *jsontext.Decoder, size int) (Object, error) {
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

		value, err := readValue(d)
		if err != nil {
			return nil, err
		}

		obj[name] = value
	}
}

func readValue(d *jsontext.Decoder) (any, error) {
	value, err := d.ReadToken()
	if err != nil {
		return nil, err
	}

	switch value.Kind() {
	case '{':
		return readObject(d, 0)
	case '[':
		items := []any{}

		for d.PeekKind() != ']' {
			item, err := readValue(d)
			if err != nil {
				return nil, err
			}

			items = append(items, item)
		}

		_, err := d.ReadToken()

		return items, err
	case '0':
		return json.Number(value.String()), nil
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
