package master

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/wireguild/netaro/internal/domain"

	"github.com/skip2/go-qrcode"
)

func writeProfile(f domain.ProfileFormat, w http.ResponseWriter, id, file string) {
	if f.ID == domain.FormatQR || f.ID == domain.FormatVPNQR {
		png, err := qrcode.Encode(file, qrcode.Medium, -6)
		if err != nil {
			http.Error(w, "profile too large", http.StatusUnprocessableEntity)
			return
		}

		w.Header().Set("Content-Type", f.MediaType)
		_, _ = w.Write(png)

		return
	}

	if f.Bundle {
		encoded, ok := strings.CutPrefix(file, "zip:")
		raw, err := base64.StdEncoding.DecodeString(encoded)

		if !ok || err != nil || len(raw) == 0 {
			http.Error(w, "invalid bundle", http.StatusBadGateway)
			return
		}

		file = string(raw)
	}

	w.Header().Set("Content-Type", f.MediaType)
	w.Header().Set("Content-Disposition", "attachment; filename="+id+f.Extension)
	fmt.Fprint(w, file)
}
