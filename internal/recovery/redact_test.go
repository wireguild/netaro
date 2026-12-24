package recovery_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/recovery"
)

func TestReportRedactsCredentials(t *testing.T) {
	const secret = "synthetic-recovery-password"
	report := recovery.Report{Complete: true, AdminPassword: secret}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if text := fmt.Sprintf(format, report); strings.Contains(text, secret) || !strings.Contains(text, "[redacted]") {
			t.Errorf("expected credential redaction for %s", format)
		}
	}
}
