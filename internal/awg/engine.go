package awg

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

const maxQuickScriptBytes = 256 << 10

const userspaceHook = `	if [[ -r "${CONFIG_FILE%.conf}.netaro-engine" ]] && [[ $(<"${CONFIG_FILE%.conf}.netaro-engine") == go ]]; then
		cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"
		return
	fi
`

const resolveQuickScript = `
set -eu
path=
if [ "$1" = host ] && systemctl cat "awg-quick@$2" >/dev/null 2>&1; then
  start=$(systemctl show --property=ExecStart --value "awg-quick@$2")
  case "$start" in
    "{ path="*"{ path="*) echo "ambiguous awg-quick service executable" >&2; exit 1 ;;
    "{ path="*";"*) start=${start#"{ path="}; path=${start%%" ; "*} ;;
    *) echo "could not identify the awg-quick service executable" >&2; exit 1 ;;
  esac
  case "$path" in
    /*/awg-quick) ;;
    *) echo "unsupported awg-quick service executable" >&2; exit 1 ;;
  esac
else
  path=$(command -v awg-quick)
fi
path=$(readlink -f "$path")
[ -f "$path" ] && [ -x "$path" ] || exit 1
printf '%s\n' "$path"
`

const installQuickScript = `
set -eu
before=$(sha256sum "$1")
[ "${before%% *}" = "$2" ] || { echo "awg-quick changed while being inspected" >&2; exit 1; }
stage=$(mktemp "${1}.netaro.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
cp -p -- "$1" "$stage"
mode=$(stat -c '%a' -- "$1")
cat > "$stage"
chmod -- "$mode" "$stage"
BASH_ENV= bash -n -- "$stage"
after=$(sha256sum "$1")
[ "$before" = "$after" ] || { echo "awg-quick changed while being inspected" >&2; exit 1; }
mv -f -- "$stage" "$1"
`

// EnableUserspaceSelection adds a per-configuration engine choice to a supported
// stock Linux awg-quick in the target. Its normal kernel path remains intact.
func (t *Target) EnableUserspaceSelection(ctx context.Context) error {
	path, err := t.Native(ctx, "", "sh", "-c", resolveQuickScript, "netaro-quick", t.Kind, t.Interface)
	if err != nil {
		return fmt.Errorf("locate awg-quick in the target: %w", err)
	}

	path = strings.TrimSuffix(path, "\n")
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n") {
		return errors.New("invalid awg-quick executable path")
	}

	stock, err := t.Native(ctx, "", "head", "-c", strconv.Itoa(maxQuickScriptBytes+1), path)
	if err != nil {
		return fmt.Errorf("read awg-quick in the target: %w", err)
	}

	patched, err := withUserspaceSelection(stock)
	if err != nil || patched == stock {
		return err
	}

	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(stock)))
	if _, err := t.Native(ctx, patched, "sh", "-c", installQuickScript, "netaro-quick", path, digest); err != nil {
		return fmt.Errorf("install userspace selection in the target's awg-quick: %w", err)
	}

	return nil
}

// EngineMarkerPath follows the same configuration symlink as stock awg-quick.
func (t *Target) EngineMarkerPath(ctx context.Context) (string, error) {
	if t.Kind == TargetDemo {
		return t.File(t.EngineMarkerName()), nil
	}

	path, err := t.ConfigPath(ctx)
	if err != nil {
		return "", err
	}

	path, ok := strings.CutSuffix(path, configExtension)
	if !ok {
		return "", errors.New("invalid AWG configuration path")
	}

	return path + engineMarkerSuffix, nil
}

// ConfigPath resolves the configuration in the same filesystem as awg-quick.
func (t *Target) ConfigPath(ctx context.Context) (string, error) {
	if t.HostLocal || t.Kind == TargetDemo {
		return filepath.EvalSymlinks(t.File(t.ConfigName()))
	}

	return t.resolvePath(ctx, filepath.Join(t.Dir, t.ConfigName()))
}

func (t *Target) resolvePath(ctx context.Context, name string) (string, error) {
	path, err := t.Native(ctx, "", "readlink", "-f", name)
	if err != nil {
		return "", fmt.Errorf("resolve the target's AWG configuration: %w", err)
	}

	path = strings.TrimSuffix(path, "\n")
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n") {
		return "", errors.New("invalid AWG configuration path")
	}

	return filepath.Join(t.Root, path), nil
}

func withUserspaceSelection(source string) (string, error) {
	const (
		addInterface         = "\nadd_if() {\n"
		addKernelDevice      = `if ! cmd ip link add "$INTERFACE" type amneziawg; then`
		startUserspaceDevice = `cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE"`
		readConfiguration    = `CONFIG_FILE="$(readlink -f "$CONFIG_FILE")"`
	)

	unsupported := errors.New("unsupported awg-quick format: expected the stock Linux AmneziaWG Bash script")
	if len(source) > maxQuickScriptBytes || strings.ContainsRune(source, 0) || strings.Count(source, addInterface) != 1 {
		return "", unsupported
	}

	shebang, _, _ := strings.Cut(source, "\n")
	switch shebang {
	case "#!/bin/bash", "#!/usr/bin/bash", "#!/usr/bin/env bash":
	default:
		return "", unsupported
	}

	before, after, _ := strings.Cut(source, addInterface)
	stock, installed := strings.CutPrefix(after, userspaceHook)

	body, _, found := strings.Cut(stock, "\n}\n")
	if !found || !hasShellLine(before, readConfiguration) ||
		!hasShellLine(body, addKernelDevice) || !hasShellLine(body, startUserspaceDevice) {
		return "", unsupported
	}

	if installed {
		return source, nil
	}

	if strings.Contains(source, engineMarkerSuffix) {
		return "", unsupported
	}

	return before + addInterface + userspaceHook + after, nil
}

func hasShellLine(script, line string) bool {
	for actual := range strings.SplitSeq(script, "\n") {
		if strings.TrimSpace(actual) == line {
			return true
		}
	}

	return false
}
