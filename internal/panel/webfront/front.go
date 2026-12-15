// Package webfront discovers and configures external ACME web servers.
package webfront

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/nscmd"
)

const (
	apache       = "apache"
	caddy        = "caddy"
	kindNone     = "none"
	kindOther    = "other"
	keyHost      = "host"
	nginx        = "nginx"
	angie        = "angie"
	actionAdd    = "add"
	actionManual = "manual"
	openResty    = "openresty"

	snippetHeader = "# Netaro ACME\n"
	challengePath = "/.well-known/acme-challenge/"
	// HostWebroot is the host directory used to serve ACME HTTP challenge files.
	HostWebroot = "/var/lib/netaro/acme"
	// ConfName is the filename used for generated ACME web server configuration.
	ConfName = "netaro-acme.conf"
)

const nginxSpace = " \t\n\r\f"

// Manager discovers the external web server and manages its ACME configuration.
type Manager struct {
	Demo                   bool
	ACMEPort, DockerSocket string
	HostPath               func(string) (string, error)
	HostCommand            func(context.Context, ...string) (string, error)
}

type webFront struct {
	kind, process, container, file, link, webroot, rootIn string
	auto, ipv6                                            bool
	test, reload                                          []string
	pid                                                   int
	port                                                  string
}

type webProcess struct {
	name string
	pid  int
}

// Info returns the detected web server and any available ACME configuration instructions.
func (p Manager) Info(ctx context.Context, host string) data.Object {
	w := p.webFront(ctx)

	view := data.Object{
		"kind": w.kind, "busy": w.kind != kindNone, "auto": w.auto, "file": w.file, "webroot": w.webroot,
		keyHost: host, "process": w.process, "container": w.container,
	}
	if w.container == "" {
		view["where"] = keyHost
	} else {
		view["where"] = "docker"
	}

	if w.kind != kindNone {
		view["snippet"] = p.webSnippet(w, host)
	}

	return view
}

func (p Manager) webFront(ctx context.Context) webFront {
	if p.Demo {
		return webFront{kind: nginx, process: nginx, file: "/etc/nginx/conf.d/" + ConfName, webroot: HostWebroot, rootIn: HostWebroot, auto: true}
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	w := webFront{kind: kindNone, webroot: HostWebroot, rootIn: HostWebroot, port: p.ACMEPort}

	out, _ := nscmd.Run(ctx, "", "ss", "-Hltnp", "sport = :"+p.ACMEPort)
	if strings.TrimSpace(out) != "" {
		w.kind = kindOther
	}

	matches := webProcesses(out)
	if len(matches) > 0 {
		for _, m := range matches {
			if m.name == "lego" {
				continue
			}

			w.process = m.name
			if slices.Contains([]string{nginx, angie, openResty, "apache2", "httpd", caddy}, w.process) {
				break
			}
		}

		if w.process == "" {
			w.kind = kindNone
		}
	}

	if w.kind == kindNone && len(matches) == 0 {
		if l, e := (&net.ListenConfig{}).Listen(ctx, "tcp", ":"+p.ACMEPort); e == nil {
			_ = l.Close()
		} else {
			w.kind = kindOther
		}
	}

	container := p.detectWebContainer(ctx, &w, matches)

	if w.container != "" || slices.Contains([]string{nginx, angie, openResty}, w.process) {
		if front, ok := p.nginxFront(ctx, w, container); ok {
			return front
		}
	}

	switch w.process {
	case "apache2", "httpd":
		w.kind = apache
		if w.container != "" {
			break
		}

		for _, a := range []struct{ dir, link, bin string }{
			{"/etc/apache2/sites-available", "/etc/apache2/sites-enabled", "apache2ctl"},
			{"/etc/httpd/conf.d", "", "apachectl"},
		} {
			dir, err := p.HostPath(a.dir)
			if err != nil {
				continue
			}

			if i, e := os.Stat(dir); e == nil && i.IsDir() {
				w.file, w.auto = filepath.Join(a.dir, ConfName), true
				if a.link != "" {
					w.link = filepath.Join(a.link, ConfName)
				}

				w.test, w.reload = []string{a.bin, "configtest"}, []string{a.bin, "graceful"}

				break
			}
		}
	case caddy:
		w.kind = caddy
	}

	return w
}

func (p Manager) webSnippet(w webFront, host string) string {
	name := host
	if strings.Contains(host, ":") {
		name = "[" + host + "]"
	}

	port := data.Or(w.port, p.ACMEPort)
	switch w.kind {
	case apache:
		return fmt.Sprintf(snippetHeader+"<VirtualHost *:%s>\n    ServerName %s\n    DocumentRoot %s\n    <Directory %s>\n        Options None\n        AllowOverride None\n        Require all granted\n    </Directory>\n</VirtualHost>\n", port, name, w.rootIn, w.rootIn)
	case caddy:
		return fmt.Sprintf(snippetHeader+"http://%s {\n    root * %s\n    file_server\n}\n", net.JoinHostPort(host, port), w.rootIn)
	default:
		v6 := ""
		if w.ipv6 {
			v6 = fmt.Sprintf("    listen [::]:%s;\n", port)
		}

		return fmt.Sprintf(snippetHeader+"server {\n    listen %s;\n%s    server_name %s;\n    root %s;\n    location ^~ %s { default_type text/plain; }\n    location / { return 404; }\n}\n", port, v6, name, w.rootIn, challengePath)
	}
}

func (p Manager) webCommand(ctx context.Context, front webFront, args ...string) (string, error) {
	if front.pid > 0 {
		return nscmd.Run(ctx, "", nscmd.Enter(front.pid, nscmd.Container, args...)...)
	}

	return p.HostCommand(ctx, args...)
}

// NameByte reports whether c is an ASCII word character, a dot, or a hyphen.
func NameByte(c byte) bool { return ascii.Word(c) || c == '.' || c == '-' }

// ValidPath reports whether path begins with a slash followed by 1 through limit allowed
// bytes.
func ValidPath(path string, limit int) bool {
	return len(path) >= 2 && len(path) <= limit+1 && path[0] == '/' && ascii.All(path[1:], pathByte)
}

// ValidWebPath checks path against the web server path limit.
func ValidWebPath(path string) bool { return ValidPath(path, 250) }

func webProcesses(output string) []webProcess {
	var processes []webProcess

	for {
		_, rest, found := strings.Cut(output, `("`)
		if !found {
			return processes
		}

		output = rest
		name, tail, found := strings.Cut(rest, `"`)

		pid, hasPID := strings.CutPrefix(tail, ",pid=")
		if !found || !hasPID || name == "" || !ascii.All(name, NameByte) {
			continue
		}

		end := 0
		for end < len(pid) && ascii.Digit(pid[end]) {
			end++
		}

		if end > 0 {
			number, _ := strconv.Atoi(pid[:end])
			processes = append(processes, webProcess{name, number})
			output = pid[end:]
		}
	}
}

func pathByte(c byte) bool { return NameByte(c) || c == '/' }
