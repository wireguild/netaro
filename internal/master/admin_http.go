package master

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"uuid"

	"github.com/wireguild/netaro/internal/domain"
	"github.com/wireguild/netaro/internal/nodestore"
	"github.com/wireguild/netaro/internal/syncwire"
)

const (
	apiPath  = "/api"
	jsonType = "application/json"
)

//nolint:gochecknoglobals // Reuse bounded buffers without retaining response writers.
var apiWriters = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, 64<<10) }}

// Batch encoder writes without buffering the whole snapshot. Keep the existing
// escaping, field selection and trailing newline of json.Encoder.
func writeAPI(w http.ResponseWriter, views []View) {
	if err := encodeAPI(w, views); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func sharedAPI(views []View) ([]byte, error) {
	var buf bytes.Buffer

	// Size the initial buffer for profiles and their two status records.
	// Cap the hint so a large gateway cannot force a huge upfront allocation.
	if len(views) > 0 {
		buf.Grow(min(len(views[0].Items), 2048) * 1536)
	}

	err := encodeAPI(&buf, views)

	return buf.Bytes(), err
}

func encodeAPI(w io.Writer, views []View) error {
	out, _ := apiWriters.Get().(*bufio.Writer)
	out.Reset(w)

	defer func() {
		out.Reset(nil)
		apiWriters.Put(out)
	}()

	if err := jsonv2.MarshalWrite(out, views, json.DefaultOptionsV1()); err != nil {
		return err
	}

	if err := out.WriteByte('\n'); err != nil {
		return err
	}

	return out.Flush()
}

func (n *Master) ServeAdmin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")

	const (
		defaultBodyBytes    = 16 << 10
		changeBodyBytes     = 4 << 20
		credentialBodyBytes = 128 << 10
		restoreBodyBytes    = 256 << 20
	)

	var limit int64 = defaultBodyBytes
	if r.URL.Path == templatesPath || r.URL.Path == maintenancePath || r.URL.Path == changePath || r.URL.Path == apiPath {
		limit = changeBodyBytes
	}

	if r.URL.Path == httpsPath || r.URL.Path == passkeyPath {
		limit = credentialBodyBytes
	}

	if r.URL.Path == restorePath {
		limit = restoreBodyBytes
	}

	// MaxBytesReader replaces ParseForm's 10 MiB cap. Only list uploads
	// need a dynamic budget, applied in lists after authentication.
	switch r.URL.Path {
	case listPath:
		limit = math.MaxInt64
	case protectionPath:
		limit = 10 << 20
	}

	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if !n.authorize(w, r) {
		return
	}

	if r.URL.Path == restorePath {
		n.restore(w, r)
		return
	}

	if r.URL.Path == maintenancePath {
		n.maintenance(w, r)
		return
	}

	if r.URL.Path == httpsPath {
		n.httpsSettings(w, r)
		return
	}

	if r.URL.Path == templatesPath {
		n.templates(w, r)
		return
	}

	if r.URL.Path == protectionPath {
		n.protect(w, r)
		return
	}

	if r.URL.Path == listPath {
		n.lists(w, r)
		return
	}

	if r.URL.Path == integrationPath {
		n.integrations(w, r)
		return
	}

	if n.serveConsole(w, r) {
		return
	}

	switch r.Method + " " + r.URL.Path {
	case "GET /api":
		v, data, e := readSnapshot(r.Context(), &n.apiQueue, func(ctx context.Context) ([]View, error) {
			return n.loadViews(ctx, viewOptions{api: true})
		}, sharedAPI)
		if e != nil {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", jsonType)

		if data != nil {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))

			if _, err := w.Write(data); err != nil {
				panic(http.ErrAbortHandler)
			}

			return
		}

		writeAPI(w, v)
	case "POST /change", "POST /api":
		n.submitChange(w, r)
	case "POST /console/share", "POST /console/invite", "POST /console/cancel", "POST /console/name", "POST /console/backup":
		n.consoleAction(w, r)
	case "POST /export":
		n.Download(w, r)
	default:
		http.NotFound(w, r)
	}
}

var errAccessChanged = errors.New("access snapshot changed")

func (c *Change) readForm(r *http.Request) error {
	f := r.PostForm.Get
	c.Action = f("action")
	c.RequestID = domain.LookupID(f("request"))
	c.Owner = domain.LookupID(f("owner"))

	c.Gateway = domain.LookupID(f("gateway"))
	if raw := f("accessRevisions"); raw != "" {
		var revisions map[string]int
		if json.Unmarshal([]byte(raw), &revisions) != nil || revisions == nil {
			return domain.ErrInvalid
		}

		c.accessRevisions = make(map[uuid.UUID]int, len(revisions))
		for key, rev := range revisions {
			id, ok := domain.ParseID(key)
			if !ok {
				return domain.ErrInvalid
			}

			c.accessRevisions[id] = rev
		}
	}

	revision, err := strconv.Atoi(f("revision"))
	if err != nil || revision < 0 {
		return errors.New("обновите страницу для получения текущей ревизии")
	}

	c.Revision = revision
	if err := c.ReadListenerForm(f); err != nil {
		return errors.New("проверьте порты и JSON Fallbacks. Для автоподбора оставьте внешний порт пустым")
	}

	if (c.Action == domain.UserField || c.Action == deviceAction || c.Action == domain.ActionCreate) && c.Resource.ID == uuid.Nil() {
		name := strings.TrimSpace(f("name"))
		if name == "" && c.Action == domain.ActionCreate && c.Resource.Kind == domain.KindPolicy {
			name = defaultPolicyName
		}

		if !validName(name) {
			return domain.ErrInvalid
		}

		c.displayName = name
		c.Resource.ID = domain.NewID()
		c.createdID = c.Resource.ID
	}

	quota, qe := strconv.ParseInt(f("quota"), 10, 64)

	expires, ee := strconv.ParseInt(f("expires"), 10, 64)
	if qe != nil && f("quota") != "" || ee != nil && f("expires") != "" || !c.numbersPresent(qe == nil, qe == nil, ee == nil) {
		return errors.New("заполните числовые поля операции. Для локального лимита нужны байты и срок. Для сброса укажите 0")
	}

	c.Resource.Quota = quota
	if c.Action == syncwire.ActionGlobal {
		c.Resource.Global = c.Resource.Quota
	}

	c.Resource.Expires = expires

	return c.PanelOptions(f)
}

func (n *Master) submitChange(w http.ResponseWriter, r *http.Request) {
	var c Change

	if r.URL.Path == apiPath {
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))

		if err != nil || media != jsonType || domain.DecodeMessage(r.Body, &c) != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			message := "Не удалось прочитать форму. Проверьте формат данных."
			if limit, ok := errors.AsType[*http.MaxBytesError](err); ok {
				message = "Размер запроса превышает " + strconv.FormatInt(limit.Limit>>20, 10) + " MiB."
			}

			http.Error(w, message, http.StatusBadRequest)

			return
		}

		if err := c.readForm(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	if scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") {
		if !c.operatorAction() {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}

		c.operatorDigest = domain.Digest([]byte(token))
	}

	c.ensurePolicyID()

	if !c.validNewIDs() {
		http.Error(w, "UUIDv7 required", http.StatusBadRequest)
		return
	}

	if e := n.changeContext(r.Context(), c); e != nil {
		n.writeChangeError(w, r, c, e)

		return
	}

	if r.URL.Path == apiPath || r.Header.Get("Accept") == jsonType {
		if c.createdID != uuid.Nil() {
			w.Header().Set("Netaro-Created", c.createdID.String())
		}

		w.WriteHeader(http.StatusNoContent)
	} else {
		http.Redirect(w, r, n.panelBase+"/", http.StatusSeeOther)
	}
}

func (n *Master) writeChangeError(w http.ResponseWriter, r *http.Request, c Change, e error) {
	if detail, ok := errors.AsType[*listError](e); ok {
		if r.URL.Path == apiPath || r.Header.Get("Accept") == jsonType {
			w.Header().Set("Content-Type", jsonType)
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(detail)
		} else {
			message := "Список пуст или содержит недопустимые записи."

			switch detail.Code {
			case listDNSRequired:
				message = "Для доменных правил укажите основной DNS политики."
			case "policy.dns.invalid":
				message = "Укажите публичный IP-адрес основного DNS."
			case listStale:
				message = "Список изменён или удалён. Обновите страницу."
			}

			http.Error(w, message, http.StatusConflict)
		}

		return
	}

	if writeFeatureError(w, r, e) {
		return
	}

	message := n.changeError(r, c)
	if r.URL.Path != apiPath {
		switch {
		case errors.Is(e, errAccessChanged):
			w.Header().Set("Netaro-Conflict", "access")
		case errors.Is(e, nodestore.ErrProfileExists):
			w.Header().Set("Netaro-Conflict", "profile")
		case errors.Is(e, nodestore.ErrUserNameTaken):
			w.Header().Set("Netaro-Conflict", "user")
		case errors.Is(e, errNoClientIPv4):
			message = "В подсети сервера нет свободных IPv4-адресов. Выберите другой сервер или освободите адрес."
		case errors.Is(e, errInvalidClientIPv4):
			message = "IPv4-адрес занят или недоступен. Укажите свободный адрес из подсети сервера или оставьте поле пустым."
		}
	}

	http.Error(w, message, http.StatusConflict)
}
