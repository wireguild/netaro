package webfront

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wireguild/netaro/internal/data"
)

func nginxIncludes(dump string) []string {
	var directories []string

	for dump != "" {
		line, rest, _ := strings.Cut(dump, "\n")

		text := strings.TrimLeft(line, " \t\r\f")
		if text == "" {
			dump = rest
			continue
		}

		text = dump[len(line)-len(text):]
		if after, ok := strings.CutPrefix(text, "include"); ok && after != "" && strings.IndexByte(nginxSpace, after[0]) >= 0 {
			if dir := nginxIncludeDir(after); dir != "" {
				directories = append(directories, dir)
			}
		}

		dump = rest
	}

	return directories
}

func nginxIncludeDir(text string) string {
	text = strings.TrimLeft(text, nginxSpace)
	if text != "" && (text[0] == '"' || text[0] == '\'') {
		text = text[1:]
	}

	end := 0
	for end < len(text) && pathByte(text[end]) {
		end++
	}

	dir := text[:end]
	if len(dir) < 3 || dir[0] != '/' || dir[len(dir)-1] != '/' || end == len(text) || text[end] != '*' {
		return ""
	}

	tail := strings.TrimPrefix(text[end+1:], ".conf")
	if tail != "" && (tail[0] == '"' || tail[0] == '\'') {
		tail = tail[1:]
	}

	if strings.HasPrefix(strings.TrimLeft(tail, nginxSpace), ";") {
		return dir[:len(dir)-1]
	}

	return ""
}

func (p Manager) nginxFront(ctx context.Context, w webFront, container data.Object) (webFront, bool) {
	bins := []string{w.process}
	if w.container != "" {
		bins = []string{nginx, angie, openResty}
	}

	for _, bin := range bins {
		dump, err := p.webCommand(ctx, w, bin, "-T")
		if err != nil {
			continue
		}

		w.kind, w.process = nginx, bin

		w.ipv6 = strings.Contains(dump, "[::]:"+w.port)
		for _, dir := range nginxIncludes(dump) {
			if !slices.Contains([]string{"conf.d", "http.d", "sites-enabled"}, filepath.Base(dir)) {
				continue
			}

			hostDir := dir
			if w.container != "" {
				hostDir = webMountDir(container, dir)

				if hostDir == "" {
					continue
				}

				w.webroot, w.rootIn = filepath.Join(hostDir, "netaro-acme"), filepath.Join(dir, "netaro-acme")
			}

			w.file, w.auto = filepath.Join(hostDir, ConfName), true
			w.test, w.reload = []string{bin, "-t"}, []string{bin, "-s", "reload"}

			return w, true
		}

		return w, true
	}

	return w, false
}
