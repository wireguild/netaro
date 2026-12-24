package domain

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// AWGFields lists non-secret interface options for snapshots and reports.
// Imported profiles retain their key on the gateway.
func AWGFields() []string {
	return []string{
		"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
		"I1", "I2", "I3", "I4", "I5",
		"ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
		"KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
	}
}

var signatureTag = regexp.MustCompile(`^<(?:b 0x(?:[a-fA-F0-9]{2})+|r[cd]? ([1-9][0-9]{0,3})|t)>`)

func validSignature(value string) bool {
	size := 0

	for value != "" {
		part := signatureTag.FindStringSubmatch(value)
		if part == nil {
			return false
		}

		switch {
		case part[1] != "":
			n, _ := strconv.Atoi(part[1])
			size += n
		case part[0] == "<t>":
			size += 4
		default:
			size += (len(part[0]) - 6) / 2
		}

		value = value[len(part[0]):]
	}

	return size > 0 && size <= 1400
}

func (v Resource) validHeaderProtection() bool {
	if v.HeaderVersion != 0 && (v.HeaderVersion < 2 || v.ImportedAWG || v.Kind != KindAWG31 && v.Kind != ExitAWG) {
		return false
	}

	if (v.HeaderVersion != 0 || v.AWGOptions != "") && !v.ImportedAWG && (v.Kind == KindAWG31 || v.Kind == ExitAWG) {
		h := v.HeaderValues()
		for _, raw := range h[:4] {
			size, err := strconv.Atoi(raw)
			if err != nil || size < 12 {
				return false
			}
		}
	}

	return true
}

func (v Resource) validObfuscation() bool {
	if !v.validHeaderProtection() {
		return false
	}

	if v.AWGOptions == "" {
		return true
	}

	if !v.IsAWG() || len(v.AWGOptions) > MaxExitProfile {
		return false
	}

	var opts map[string]string
	if json.Unmarshal([]byte(v.AWGOptions), &opts) != nil || opts == nil {
		return false
	}

	if v.ImportedAWG && !validImportedOptions(opts) {
		return false
	}

	p := ExitProfile{}
	p.Exit.Kind = ExitAWG

	var sink strings.Builder

	for _, name := range AWGFields() {
		value, ok := opts[name]
		if !ok {
			continue
		}

		switch name[0] {
		case 'J', 'S', 'H':
			if !v.ImportedAWG {
				return false
			}
		case 'I':
			if !validSignature(value) {
				return false
			}
		default:
			if v.Kind == KindAWG15 || v.Kind == KindAWG20 {
				return false
			}
		}

		if value == "" || strings.IndexFunc(value, unicode.IsControl) >= 0 || strings.Contains(value, "#") || !p.awgParameter(strings.ToLower(name), value, &sink) {
			return false
		}

		delete(opts, name)
	}

	return len(opts) == 0
}

func validImportedOptions(opts map[string]string) bool {
	lo, _ := strconv.Atoi(opts["Jmin"])

	hi, _ := strconv.Atoi(opts["Jmax"])
	if opts["Jmax"] != "" && lo > hi {
		return false
	}

	for _, k := range []string{"S1", "S2", "S3", "S4"} {
		n, _ := strconv.Atoi(opts[k])
		if n > 1200 {
			return false
		}
	}

	if opts["H1"] != "" && opts["H2"] != "" && opts["H3"] != "" && opts["H4"] != "" {
		check := Resource{Kind: KindAWG20, H1: opts["H1"], H2: opts["H2"], H3: opts["H3"], H4: opts["H4"], S1: opts["S1"], S2: opts["S2"]}
		if !check.validHeaders() {
			return false
		}
	}

	return true
}

func (v *Resource) EditObfuscation(f func(string) string) error {
	if !v.IsAWG() || v.IsInstance() && !v.Disabled || v.PreviousExit != nil {
		return ErrInvalid
	}

	if f("rotateheader") == "on" {
		v.HeaderVersion = max(1, v.HeaderVersion) + 1
	}

	if !v.ImportedAWG {
		var err error

		for key, dst := range map[string]*int{"jc": &v.Jc, "jmin": &v.Jmin, "jmax": &v.Jmax} {
			*dst, err = strconv.Atoi(f(key))
			if err != nil {
				return ErrInvalid
			}
		}

		v.S1, v.S2, v.S3, v.S4 = f("s1"), f("s2"), f("s3"), f("s4")
		v.H1, v.H2, v.H3, v.H4 = f("h1"), f("h2"), f("h3"), f("h4")
	}

	v.ReadAWGOptions(f)

	if !v.validClientOptions() {
		return ErrInvalid
	}

	return nil
}

// ReadAWGOptions collects the public options shared by server and exit forms.
// ValidShape checks their values against the selected engine before storage.
func (v *ListenerConfig) ReadAWGOptions(f func(string) string) {
	opts := map[string]string{}

	for _, name := range AWGFields() {
		if !v.ImportedAWG && (name[0] == 'J' || name[0] == 'S' || name[0] == 'H') {
			continue
		}

		if value := strings.TrimSpace(f(strings.ToLower(name))); value != "" {
			opts[name] = value
		}
	}

	raw, _ := json.Marshal(opts)

	v.AWGOptions = string(raw)
}
