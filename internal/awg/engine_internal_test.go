package awg

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wireguild/netaro/internal/awg/config"
)

const stockEngineFixture = `#!/bin/bash
set -e
CONFIG_FILE="$1"
CONFIG_FILE="$(readlink -f "$CONFIG_FILE")"
INTERFACE=${1##*/}
INTERFACE=${INTERFACE%.conf}

cmd() {
	printf '%s\n' "$*"
}

add_if() {
	if ! cmd ip link add "$INTERFACE" type amneziawg; then
		cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"
	fi
}

add_if
`

func TestSavePreservesCanonicalConfigLink(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "applied"
		if fail {
			name = "rolled back"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			canonical := filepath.Join(dir, "managed")
			if err := os.Mkdir(canonical, 0o700); err != nil {
				t.Fatal(err)
			}
			const before = "[Interface]\nListenPort = 51820\n"
			file := filepath.Join(canonical, "awg0.conf")
			if err := os.WriteFile(file, []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
			target := &Target{Kind: TargetHost, Dir: dir, Interface: DefaultInterface, HostLocal: true}
			link := filepath.Join("managed", "awg0.conf")
			if err := os.Symlink(link, target.File(target.ConfigName())); err != nil {
				t.Fatal(err)
			}
			command := "#!/bin/sh\nexit 0\n"
			if fail {
				command = "#!/bin/sh\nexit 1\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "awg"), []byte(command), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			next := config.Parse("[Interface]\nListenPort = 51821\n")
			if err := target.Save(t.Context(), next, false); (err != nil) != fail {
				t.Fatalf("Save error = %v, want error %t", err, fail)
			}
			gotLink, linkErr := os.Readlink(target.File(target.ConfigName()))
			gotContents, readErr := os.ReadFile(file)
			if err := errors.Join(linkErr, readErr); err != nil || gotLink != link {
				t.Errorf("configuration link = %q, err = %v", gotLink, err)
			}
			want := next.Render(false)
			if fail {
				want = before
			}
			if string(gotContents) != want {
				t.Errorf("canonical configuration = %q, want %q", gotContents, want)
			}
		})
	}
}

func TestSaveRestoresManagedLiveConfigAfterSyncFailure(t *testing.T) {
	dir := t.TempDir()
	target := &Target{Kind: TargetHost, Dir: dir, Interface: DefaultInterface, HostLocal: true}
	const previous = "[Interface]\nAddress = 10.8.1.1/24\nListenPort = 51820\n"
	const stripped = "[Interface]\nListenPort = 51820\n"
	file := target.File(target.ConfigName())
	if err := os.WriteFile(file, []byte(previous), 0o600); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(dir, "live.conf")
	const fixture = `#!/bin/sh
set -eu
test "$1:$2" = "syncconf:awg0"
cat "$3" > "$NETARO_TEST_LIVE_CONFIG"
if grep -qx 'ListenPort = 51821' "$3"; then
    printf 'fixture stopped after applying part of the update\n' >&2
    exit 7
fi
`
	if err := os.WriteFile(filepath.Join(dir, "awg"), []byte(fixture), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_TEST_LIVE_CONFIG", live)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	next := config.Parse(strings.Replace(previous, "51820", "51821", 1))
	if err := target.Save(t.Context(), next, false); err == nil ||
		!strings.Contains(err.Error(), "fixture stopped after applying part of the update") {
		t.Fatalf("Save error = %v, want the original sync error", err)
	}
	for path, want := range map[string]string{file: previous, live: stripped} {
		contents, err := os.ReadFile(path)
		if err != nil || string(contents) != want {
			t.Errorf("%s = %q, read error = %v, want %q", path, contents, err, want)
		}
	}
}

func TestEnableUserspaceSelectionPreservesStockEngineForOtherInterfaces(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("exercises a native Linux awg-quick installation")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("WG_QUICK_USERSPACE_IMPLEMENTATION", "")
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	quick := filepath.Join(dir, "distribution-quick")
	link := filepath.Join(dir, "awg-quick")
	if err := os.WriteFile(quick, []byte(stockEngineFixture), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(quick, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"awg0.conf", "awg0.netaro-engine", "awg1.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("go\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target := &Target{Kind: TargetHost, Dir: dir, Interface: DefaultInterface, HostLocal: true}
	for range 2 {
		if err := target.EnableUserspaceSelection(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	installed, err := os.ReadFile(quick)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(installed), userspaceHook) != 1 {
		t.Fatal("expected exactly one engine selection hook")
	}
	info, err := os.Stat(quick)
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("mode was not preserved: %v, %v", info, err)
	}
	symlink, err := os.Readlink(link)
	if err != nil || symlink != quick {
		t.Fatalf("binary symlink was replaced: %q, %v", symlink, err)
	}
	for _, test := range []struct{ file, want string }{
		{"awg0.conf", "amneziawg-go awg0"},
		{"awg1.conf", "ip link add awg1 type amneziawg"},
	} {
		out, err := target.Native(t.Context(), "", link, filepath.Join(dir, test.file))
		if err != nil || strings.TrimSpace(out) != test.want {
			t.Errorf("%s got %q with error %v, want %q", test.file, out, err, test.want)
		}
	}
}

func TestUserspaceSelectionRejectsAnUnrecognizedScript(t *testing.T) {
	for _, script := range []string{
		"#!/bin/bash\n# netaro-engine in an unrelated file\n",
		strings.Replace(stockEngineFixture, "type amneziawg", "type wireguard", 1),
		strings.Replace(stockEngineFixture, "/bin/bash", "/bin/sh", 1),
	} {
		if _, err := withUserspaceSelection(script); err == nil {
			t.Fatalf("accepted unrelated script: %q", script)
		}
	}
}

func TestEnableUserspaceSelectionUsesServiceExecutableAndCanonicalConfig(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("exercises a native Linux awg-quick installation")
	}
	dir := t.TempDir()
	service := filepath.Join(dir, "distribution")
	canonical := filepath.Join(dir, "canonical")
	for _, path := range []string{service, canonical} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	executable := filepath.Join(service, "awg-quick")
	alternate := filepath.Join(dir, "awg-quick")
	for _, path := range []string{executable, alternate} {
		if err := os.WriteFile(path, []byte(stockEngineFixture), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const systemctl = `#!/bin/bash
set -eu
case "$1" in
	cat) exit 0 ;;
	show) printf '{ path=%s ; argv[]=%s up awg0 ; }\n' "$NETARO_FIXTURE_QUICK" "$NETARO_FIXTURE_QUICK" ;;
	*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(systemctl), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NETARO_FIXTURE_QUICK", executable)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	config := filepath.Join(canonical, "awg0.conf")
	if err := os.WriteFile(config, []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := &Target{Kind: TargetHost, Dir: dir, Interface: DefaultInterface, HostLocal: true}
	if err := os.Symlink(config, target.File(target.ConfigName())); err != nil {
		t.Fatal(err)
	}
	marker, err := target.EngineMarkerPath(t.Context())
	if err != nil || marker != filepath.Join(canonical, target.EngineMarkerName()) {
		t.Fatalf("marker = %q, err = %v", marker, err)
	}
	if err := target.EnableUserspaceSelection(t.Context()); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(executable)
	if err != nil || !strings.Contains(string(updated), userspaceHook) {
		t.Fatalf("service executable has no hook: %v", err)
	}
	untouched, err := os.ReadFile(alternate)
	if err != nil || string(untouched) != stockEngineFixture {
		t.Fatalf("modified different executable from PATH: %v", err)
	}
}
