// Package ui serves the web pages and assets embedded in the Go binary.
package ui

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/wireguild/netaro/internal/ascii"
	"github.com/wireguild/netaro/internal/web/encoding"
	"github.com/wireguild/netaro/internal/web/etag"
	"github.com/wireguild/netaro/internal/web/httpserver"
)

const (
	assetVersionPrefix = "v-"
	assetDigestBytes   = 6
)

// Fetch the dashboard again when the connection drops before its scripts can start React.
const dashboardReconnect = `(() => {
  let timer;
  const marker = "netaro.console.bootstrap-retry";
  async function recover() {
    if (document.getElementById("root")?.firstChild) return;
    if (document.readyState === "complete" && navigator.onLine) {
      try {
        if (sessionStorage.getItem(marker)) return;
        const page = await fetch(location.pathname + location.search, { cache: "no-store", signal: AbortSignal.timeout(3500) });
        if (page.ok && !document.getElementById("root")?.firstChild) {
          sessionStorage.setItem(marker, "1");
          location.reload();
          return;
        }
      } catch { /* Wait for the connection to return. */ }
    }
    timer = setTimeout(recover, 2500);
  }
  window.addEventListener("error", (event) => {
    if (!(event.target instanceof HTMLScriptElement) && event.target?.rel !== "modulepreload") return;
    clearTimeout(timer);
    timer = setTimeout(recover, 500);
  }, true);
})();`

//go:embed static
var embedded embed.FS

//go:generate pnpm --dir ../../../frontend run build

var (
	loadAssets        = sync.OnceValues(readAssets)               //nolint:gochecknoglobals // Cache immutable embedded resources across HTTP requests.
	pageAssetReplacer = sync.OnceValue(func() *strings.Replacer { //nolint:gochecknoglobals // Cache immutable embedded resources across HTTP requests.
		_, tag := loadAssets()

		pairs := make([]string, 0, 24)

		for _, attr := range []string{`src="`, `href="`} {
			for _, path := range []string{"static/", "/s/assets/"} {
				prefix := attr + path
				for _, name := range []string{`manifest.webmanifest"`, `"`} {
					pairs = append(pairs, prefix+name, prefix+name)
				}

				pairs = append(pairs, prefix, prefix+assetVersionPrefix+tag+"/")
			}
		}

		return strings.NewReplacer(pairs...)
	})
)

// ProfilesTemplate loads the static shadcn markup once on the master. Only
// html/template receives the per-request gateway names and download URLs.
var ProfilesTemplate = sync.OnceValues(func() (*template.Template, error) { //nolint:gochecknoglobals // Cache immutable embedded resources across HTTP requests.
	b, err := embedded.ReadFile("static/console/profiles.html")
	if err != nil {
		return nil, err
	}

	return template.New("profiles").Parse(pageAssetReplacer().Replace(string(b)))
})

type asset struct {
	contentType string
	identity    representation
	gzip        func() representation
}

type representation struct {
	body []byte
	etag string
}

// Page writes a named embedded page.
func Page(w http.ResponseWriter, name string) {
	PageStatus(w, name, http.StatusOK)
}

// MiniAppPage confines the Telegram SDK and Web client embedding to the Mini App.
func MiniAppPage(w http.ResponseWriter) {
	policy := w.Header().Get("Content-Security-Policy")
	policy = strings.Replace(policy, "script-src 'self';", "script-src 'self' https://telegram.org/js/telegram-web-app.js;", 1)
	policy = strings.Replace(policy, "frame-ancestors 'none';", "frame-ancestors https://web.telegram.org;", 1)

	w.Header().Set("Content-Security-Policy", policy)

	b, _ := embedded.ReadFile("static/share.html")
	page := strings.Replace(string(b), "<!-- mini-app -->", `<script src="https://telegram.org/js/telegram-web-app.js?65"></script>`, 1)

	w.Header().Set("Content-Type", httpserver.HTMLContentType)
	w.Header().Set("Cache-Control", "no-store")

	_, _ = w.Write([]byte(pageAssetReplacer().Replace(page)))
}

// PageStatus writes a named page with the supplied HTTP status.
func PageStatus(w http.ResponseWriter, name string, status int) {
	b, _ := embedded.ReadFile("static/" + name)

	w.Header().Set("Content-Type", httpserver.HTMLContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(pageAssetReplacer().Replace(string(b))))
}

// DashboardPage serves the single embedded React console.
func DashboardPage(w http.ResponseWriter, r *http.Request, base, workspace string) {
	b, err := embedded.ReadFile("static/console/index.html")
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Netaro UI unavailable. Run go generate ./internal/web/ui before building.", http.StatusServiceUnavailable)

		return
	}

	_, tag := loadAssets()
	prefix := html.EscapeString(base) + "/static/" + assetVersionPrefix + tag + "/"

	var scripts strings.Builder
	fmt.Fprintf(&scripts, "<script>%s</script>", dashboardReconnect)

	if policy := w.Header().Get("Content-Security-Policy"); policy != "" {
		if r.URL.Query().Get("telegram") == "1" && r.URL.Path == base+"/" {
			// Pin the reviewed SDK bytes on the authenticated console.
			const integrity = "sha384-Vfd/BDDodKSHihoWEYUp7viIzknmkv8bWNw7o3LJsq4ziOpCagWvXEZLJH5cAgh0"
			fmt.Fprintf(&scripts, `<script src="https://telegram.org/js/telegram-web-app.js?65" integrity="%s" crossorigin="anonymous"></script>`, integrity)
			policy = strings.Replace(policy, "script-src 'self';", "script-src 'self' '"+integrity+"';", 1)
			policy = strings.Replace(policy, "frame-ancestors 'none';", "frame-ancestors https://web.telegram.org;", 1)
		}

		digest := sha256.Sum256([]byte(dashboardReconnect))
		w.Header().Set("Content-Security-Policy", strings.Replace(policy, "script-src 'self'", "script-src 'self' 'sha256-"+base64.StdEncoding.EncodeToString(digest[:])+"'", 1))
	}

	fmt.Fprintf(&scripts, `<link rel="manifest" href="%s/static/manifest.webmanifest">`, html.EscapeString(base))

	for _, file := range []string{"browser-session.js", "view-stream.js", "passkeys.js", "console-session.js"} {
		fmt.Fprintf(&scripts, "<script defer src=\"%sjs/%s\"></script>", prefix, file)
	}

	fmt.Fprintf(&scripts, `<script defer src="%si18n/ru.js"></script>`, prefix)
	page := strings.NewReplacer(
		`src="./`, `src="`+prefix+"console/",
		`href="./`, `href="`+prefix+"console/",
		`name="netaro-base" content=""`, `name="netaro-base" content="`+html.EscapeString(base)+`"`,
		`name="netaro-workspace" content="node"`, `name="netaro-workspace" content="`+workspace+`"`,
		`name="netaro-assets" content=""`, `name="netaro-assets" content="`+prefix+`"`,
		"<!-- netaro browser scripts -->", scripts.String(),
	).Replace(string(b))
	writeAdminPage(w, r, page)
}

// Asset serves a matching embedded asset and reports whether it handled the request.
func Asset(w http.ResponseWriter, r *http.Request, name string, share bool) bool {
	assets, tag := loadAssets()
	cache := "no-cache"

	if version, rest, found := strings.Cut(name, "/"); found && len(version) == len(assetVersionPrefix)+hex.EncodedLen(assetDigestBytes) &&
		strings.HasPrefix(version, assetVersionPrefix) && ascii.All(version[len(assetVersionPrefix):], ascii.LowerHex) {
		name = rest

		if version[len(assetVersionPrefix):] == tag {
			cache = "private, max-age=31536000, immutable"
		}
	}

	publicFont := path.Dir(name) == "console/public" && path.Ext(name) == ".woff2"
	if !fs.ValidPath(name) || path.Ext(name) == ".html" || share && !publicAsset(name) && !publicFont {
		return false
	}

	a, ok := assets[name]
	if !ok {
		return false
	}

	gzip, identity := encoding.GzipWeights(r.Header.Values(encoding.AcceptEncodingHeader))
	w.Header().Add("Vary", encoding.AcceptEncodingHeader)

	rep := a.identity
	encoded := false

	if a.gzip != nil && gzip > 0 && (identity < 0 || gzip >= identity) {
		if compressed := a.gzip(); compressed.body != nil {
			rep = compressed
			encoded = true
		}
	}

	if !encoded && identity == 0 {
		w.WriteHeader(http.StatusNotAcceptable)
		return true
	}

	if etag.IfMatchFailed(r.Header, rep.etag) {
		w.WriteHeader(http.StatusPreconditionFailed)
		return true
	}

	if encoded {
		w.Header().Set(encoding.ContentEncodingHeader, encoding.GzipEncoding)
	}

	w.Header().Set("Cache-Control", cache)
	w.Header().Set(etag.ETagHeader, rep.etag)

	if etag.Matches(etag.IfNoneMatch(r.Header), rep.etag, true) {
		w.WriteHeader(http.StatusNotModified)
		return true
	}

	w.Header().Set("Content-Type", a.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(rep.body)))

	if r.Method != http.MethodHead {
		_, _ = w.Write(rep.body)
	}

	return true
}

func writeAdminPage(w http.ResponseWriter, r *http.Request, page string) {
	body := []byte(page)
	gzip, identity := encoding.GzipWeights(r.Header.Values(encoding.AcceptEncodingHeader))
	w.Header().Set("Vary", encoding.AcceptEncodingHeader)
	w.Header().Set("Cache-Control", "no-store")

	if gzip > 0 && (identity < 0 || gzip >= identity) {
		body = encoding.Gzip(body)

		w.Header().Set(encoding.ContentEncodingHeader, encoding.GzipEncoding)
	} else if identity == 0 {
		w.WriteHeader(http.StatusNotAcceptable)
		return
	}

	w.Header().Set("Content-Type", httpserver.HTMLContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))

	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func publicAsset(name string) bool {
	switch name {
	case "profiles-theme.js", "console/public/share.js", "console/public/style.css", "js/view-stream.js", "i18n.js", "i18n/en.js", "i18n/ru.js", "i18n/zh.js", "qrcode.js", "icons/netaro-favicon.png":
		return true
	}

	return false
}

// Build the index only in processes that serve the UI. Network helper commands
// use the same binary but do not need the assets or their compressed forms.
func readAssets() (map[string]asset, string) {
	assets := map[string]asset{}
	h := sha256.New()
	_ = fs.WalkDir(embedded, "static", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}

		b, err := embedded.ReadFile(name)
		if err != nil {
			return err
		}

		sum := sha256.Sum256(b)
		contentType := assetContentType(name)
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%x\n", name, contentType, sum)
		a := asset{contentType: contentType, identity: representation{body: b, etag: fmt.Sprintf(`"%x"`, sum)}}

		switch path.Ext(name) {
		case ".js", ".css", ".webmanifest":
			a.gzip = sync.OnceValue(func() representation { return compressAsset(b) })
		}

		assets[strings.TrimPrefix(name, "static/")] = a

		return nil
	})

	return assets, hex.EncodeToString(h.Sum(nil)[:assetDigestBytes])
}

func assetContentType(name string) string {
	ext := path.Ext(name)

	ctype := mime.TypeByExtension(ext)
	switch ext {
	case ".js":
		ctype = "text/javascript; charset=utf-8"
	case ".webmanifest":
		ctype = "application/manifest+json"
	case ".woff2":
		ctype = "font/woff2"
	}

	if ctype == "" {
		ctype = httpserver.BinaryMediaType
	}

	if strings.HasPrefix(ctype, "text/") && !strings.Contains(ctype, "charset=") {
		ctype += "; charset=utf-8"
	}

	return ctype
}

func compressAsset(body []byte) representation {
	compressed := encoding.GzipStatic(body)
	if len(compressed) >= len(body) {
		return representation{}
	}

	return representation{body: compressed, etag: fmt.Sprintf(`"%x"`, sha256.Sum256(compressed))}
}
