package config_test

import (
	"os"
	"path/filepath"
	"testing"

	configfile "github.com/wireguild/netaro/internal/installer/config"
)

func TestReadKeepsExplicitEmptyAndLiteralValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netaro.conf")
	content := "# configuration\nHOST_ROOT=\nPASSWORD='example # $literal' # comment\nPORT=8080 # old\nPORT = 9090\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := configfile.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if root, present := values["HOST_ROOT"]; root != "" || !present {
		t.Fatal("explicit empty host root was lost")
	}
	if values["PASSWORD"] != "example # $literal" || values["PORT"] != "9090" {
		t.Fatal("quoted value or last assignment was lost")
	}
	if err := os.WriteFile(path, []byte("PASSWORD='unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := configfile.Read(path); err == nil {
		t.Fatal("accepted unterminated quoted value")
	}
}

func TestReadSupportsInstallerEscaping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netaro.conf")
	if err := os.WriteFile(path, []byte(`PANEL_PASSWORD="prefix # $literal \\ \"quote\""`), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := configfile.Read(path)
	if err != nil || values["PANEL_PASSWORD"] != `prefix # $literal \ "quote"` {
		t.Fatalf("read value = %q, err = %v", values["PANEL_PASSWORD"], err)
	}
}

func TestReadRejectsMalformedAssignmentsWithoutPartialResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netaro.conf")
	for _, line := range []string{"1PORT=80", "NOT AN ASSIGNMENT", "=value", `VALUE="bad\q"`, `VALUE="ok" extra`, `VALUE="unterminated`, "VALUE='ok' trailing"} {
		if err := os.WriteFile(path, []byte("PORT=8080\n"+line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := configfile.Read(path); err == nil || got != nil {
			t.Errorf("%q returned %v, %v", line, got, err)
		}
	}
}
