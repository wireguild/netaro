package master

import (
	"encoding/json"
	"fmt"
	"github.com/wireguild/netaro/internal/domain"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
	"github.com/wireguild/netaro/internal/telegram"
)

func TestRedactedDiagnosticsPreserveJSON(t *testing.T) {
	const secret = "018f0000-0000-7000-8000-0123456789ab"
	for _, value := range []any{
		botSettings{Token: secret, Secret: secret, BackupPassword: secret},
		nodestore.Invitation{Token: secret},
		nodestore.Archive{Link: nodestore.Invitation{Token: secret}},
		syncwire.Hello{Token: secret}, syncwire.Reply{Ticket: &syncwire.Ticket{Nonce: secret}},
		syncwire.Ticket{Nonce: secret}, syncwire.BotDial{ID: domain.LookupID(secret)}, syncwire.Transfer{Nonce: secret, File: secret},
		syncwire.Job{Result: secret}, telegram.Request{Token: secret},
	} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, value)
			if strings.Contains(text, secret) || !strings.Contains(text, "[redacted]") {
				t.Errorf("%T: expected redaction for %s", value, format)
			}
		}
		raw, err := json.Marshal(value)
		if err != nil || !strings.Contains(string(raw), secret) {
			t.Errorf("%T: missing JSON field", value)
		}
	}
}
