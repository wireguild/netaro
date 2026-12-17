package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/awg"
	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	"github.com/wireguild/netaro/internal/panel/backup"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/router/policy"
	"github.com/wireguild/netaro/internal/router/routeid"
	"github.com/wireguild/netaro/internal/telegram"
)

const (
	telegramPathFile      = "telegram-path.json"
	telegramFallbackGrace = 10 * time.Minute
)

const telegramBackupRevisionKey = "backup_revision"

var (
	errTelegramBackupUncertain = errors.New("delivery status of the Telegram backup is unknown")
	errTelegramBackupNotDue    = errors.New("scheduled Telegram backup is not due")
)

type telegramPath struct {
	Chosen string
	Via    string  `json:"via"`
	Since  float64 `json:"since"`
}

type telegramBackupConfiguration struct {
	token, chat, via, password string
	fallback                   bool
}

func (p *Panel) telegramSettings() data.Object {
	return data.Map(p.store.Revision().Field(keySettings, "telegram"))
}

func savedTelegram(state data.Object) data.Object {
	return data.Map(data.Map(state[keySettings])["telegram"])
}

func telegramBackupRevision(cfg data.Object) string {
	return data.String(cfg[telegramBackupRevisionKey])
}

func backupTelegramConfiguration(cfg data.Object) telegramBackupConfiguration {
	return telegramBackupConfiguration{
		data.String(cfg[keyToken]), chatlink.ChatID(cfg[keyChatID]), tgVia(cfg),
		data.String(cfg["backup_pw"]), cfg[keyFallback] != false,
	}
}

func telegramControlChat(cfg data.Object) string {
	if cfg["control"] != true {
		return ""
	}

	id, ok := chatlink.ParseChatID(cfg["control_chat_id"])
	if !ok {
		return ""
	}

	id = data.Or(id, chatlink.ChatID(cfg[keyChatID]))

	number, err := strconv.ParseInt(id, 10, 64)
	if err != nil || number <= 0 {
		return ""
	}

	return strconv.FormatInt(number, 10)
}

func (p *Panel) telegram(ctx context.Context, method, name string, b data.Object) (any, error) {
	if name == "telegram" && method == http.MethodPut {
		err := p.store.Update(func(st data.Object) error {
			return applyTelegramSettings(st, b)
		})

		return success(), err
	}

	if method != http.MethodPost {
		return nil, missing()
	}

	cfg := p.telegramSettings()
	token := data.Or(data.String(b[keyToken]), data.String(cfg[keyToken]))
	via := data.Or(data.String(b[keyVia]), tgVia(cfg))

	switch name {
	case "telegram/test":
		chat, ok := chatlink.ParseChatID(b[keyChatID])

		chat = data.Or(chat, chatlink.ChatID(cfg[keyChatID]))
		if !ok || chat == "" {
			return invalidResult("err.bad_value", keyChatID)
		}

		reply, err := p.tgRequest(ctx, token, "sendMessage", url.Values{keyChatID: {chat}, keyText: {"Netaro — тестовое уведомление"}}, via)
		if err != nil {
			var (
				invalid  apiError
				response telegram.APIError
			)
			switch {
			case errors.As(err, &invalid):
				return nil, err
			case errors.As(err, &response):
				switch response.Code {
				case http.StatusUnauthorized, http.StatusNotFound:
					return nil, problem(http.StatusBadGateway, "tg.test_token_rejected")
				case http.StatusBadRequest, http.StatusForbidden:
					return nil, problem(http.StatusBadGateway, "tg.test_chat_rejected")
				case http.StatusTooManyRequests:
					return nil, problem(http.StatusBadGateway, "tg.test_rate_limited")
				}

				return nil, problem(http.StatusBadGateway, "tg.test_rejected")
			default:
				return nil, problem(http.StatusBadGateway, "tg.test_unconfirmed")
			}
		}

		return data.Object{"ok": true, keyChatID: chat, "message_id": data.Map(reply["result"])["message_id"]}, nil
	default:
		return nil, missing()
	}
}

func validateTelegramBackup(cfg data.Object, revision string) error {
	if revision == "" || revision != telegramBackupRevision(cfg) {
		return problem(http.StatusConflict, "tg.backup_settings_changed")
	}

	if !telegram.ValidToken(data.String(cfg[keyToken])) {
		return invalid("err.bad_value", keyToken)
	}

	if chatlink.ChatID(cfg[keyChatID]) == "" {
		return invalid("err.bad_value", keyChatID)
	}

	if data.String(cfg["backup_pw"]) == "" {
		return invalid("tg.backup_password_required", "backup_pw")
	}

	return nil
}

func telegramBackupDue(cfg data.Object, now float64) bool {
	if cfg[keyEnabled] != true || chatlink.ChatID(cfg[keyChatID]) == "" {
		return false
	}

	var days int

	switch cfg[keyBackup] {
	case "daily":
		days = 1
	case "weekly":
		days = 7
	default:
		return false
	}

	last := max(data.Number(cfg["backup_last"]), data.Number(cfg["backup_attempt"]))

	return now-last >= float64(days*secondsPerDay)
}

func (p *Panel) telegramBackup(ctx context.Context, revision string, scheduled bool, start func() error) (any, error) {
	cfg := p.telegramSettings()
	if scheduled && !telegramBackupDue(cfg, data.Now()) {
		return nil, errTelegramBackupNotDue
	}

	if err := validateTelegramBackup(cfg, revision); err != nil {
		return nil, err
	}

	settings := backupTelegramConfiguration(cfg)

	doc, err := p.makeBackup(ctx)
	if err != nil {
		return nil, err
	}

	plain, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}

	raw, err := backup.Encrypt(ctx, settings.password, plain)
	clear(plain)

	if err != nil {
		return nil, err
	}

	name := "netaro-backup-" + time.Now().Format(time.DateOnly) + ".json.enc"

	var payload bytes.Buffer

	writer := multipart.NewWriter(&payload)
	if err = writer.WriteField(keyChatID, settings.chat); err != nil {
		return nil, err
	}

	file, err := writer.CreateFormFile("document", name)
	if err != nil {
		return nil, err
	}

	if _, err = file.Write(raw); err != nil {
		return nil, err
	}

	if err = writer.Close(); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if start != nil {
		if err := start(); err != nil {
			return nil, err
		}
	}

	if err := p.store.Update(func(state data.Object) error {
		cfg := savedTelegram(state)

		now := data.Now()
		if scheduled && !telegramBackupDue(cfg, now) {
			return errTelegramBackupNotDue
		}

		if telegramBackupRevision(cfg) != revision {
			return problem(http.StatusConflict, "tg.backup_settings_changed")
		}
		// Record a possible submission before handing bytes to Telegram.
		cfg["backup_attempt"] = now

		return nil
	}); err != nil {
		return nil, err
	}

	_, err = p.telegramPost(ctx, settings.token, "sendDocument", writer.FormDataContentType(), payload.Bytes(), settings.via, &settings.fallback)

	return data.Object{"ok": true, "encrypted": true}, err
}

func (p *Panel) recordTelegramBackup(revision string, err error) {
	_ = p.store.Update(func(state data.Object) error {
		cfg := savedTelegram(state)
		if telegramBackupRevision(cfg) != revision || cfg == nil {
			return nil
		}

		switch {
		case err == nil:
			cfg["backup_last"], cfg["backup_error"] = data.Now(), nil
		case errors.Is(err, errTelegramBackupUncertain):
			cfg["backup_error"] = data.Object{"$t": "tg.backup_unknown"}
		default:
			if api, ok := errors.AsType[apiError](err); ok {
				cfg["backup_error"] = data.Object{"$t": api.label, "p": api.params}
			} else {
				cfg["backup_error"] = data.Object{"$t": opstate.FailedCode}
			}
		}

		return nil
	})
}

func (p *Panel) tgRequest(ctx context.Context, token, method string, fields url.Values, via string) (data.Object, error) {
	return p.telegramPost(ctx, token, method, "application/x-www-form-urlencoded", []byte(fields.Encode()), via, nil)
}

// A backup uses its saved fallback setting and stops after the first possible
// submission. Other Telegram requests still use the current setting.
func (p *Panel) telegramPost(ctx context.Context, token, method, contentType string, body []byte, via string, backupFallback *bool) (data.Object, error) {
	if !telegram.ValidToken(token) {
		return nil, invalid("err.bad_value", keyToken)
	}

	rev := p.store.Revision()

	state := data.Object{keySettings: rev.Field(keySettings), keyUpstreams: rev.Field(keyUpstreams)}
	if via == policy.OutboundBlock || !outboundOK(state, via) {
		return nil, invalid("err.bad_outbound", keyVia)
	}

	via = policy.CanonicalOutbound(via)
	n := p.current()
	paths, preferredFallback := p.telegramPaths(state, n, via, backupFallback)

	var firstErr error

	request := telegram.Request{Token: token, Method: method, Type: contentType, Body: body}

	for _, path := range paths {
		var doc data.Object

		attempted := false

		mark, err := telegramRoute(n.plan, path)
		switch {
		case err != nil:
		case mark == 0:
			var source string
			if path != policy.SystemSource {
				source = p.ownSource()
			}

			attempted = true

			doc, err = telegram.Send(ctx, request, router.OutboundHTTPTransport(source))
			if errors.Is(err, telegram.ErrInvalidRequest) {
				err = invalid("err.bad_value", keyToken)
			}
		case n.target == nil || n.target.Kind == awg.TargetDemo:
			err = errors.New("selected Telegram exit is unavailable")
		default:
			effective, _ := n.plan.Effective(path)
			ip := policy.SourceIP(effective)
			raw, _ := json.Marshal(telegram.RoutedRequest{Request: request, Mark: mark, IPv6: ip.Is6()})

			bin, e := os.Executable()
			if e != nil {
				err = e
				break
			}

			var response string

			attempted = true

			response, err = n.target.Net(ctx, string(raw), bin, telegram.RequestCommand)
			if err == nil {
				doc, err = data.Decode(strings.NewReader(response))
			}
		}

		if err != nil {
			if backupFallback != nil && attempted {
				return nil, errTelegramBackupUncertain
			}

			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		if backupFallback != nil && !data.Bool(doc["ok"]) && data.Number(doc["error_code"]) == 0 {
			return nil, errTelegramBackupUncertain
		}

		if path == via {
			_ = p.documents().Remove(telegramPathFile)
		} else if path != preferredFallback {
			// Reusing the alternate does not postpone the next retry of the chosen route.
			_ = p.documents().Write(telegramPathFile, telegramPath{Chosen: via, Via: path, Since: data.Now()})
		}

		if err := telegram.CheckResponse(doc); err != nil {
			return nil, err
		}

		return doc, nil
	}

	return nil, firstErr
}

func telegramRoute(plan router.Plan, path string) (int, error) {
	effective, tunnel := plan.Effective(path)

	_, viaExit := plan.Exits[path]
	switch {
	case effective == policy.OutboundBlock || viaExit && tunnel == 0:
		return 0, errors.New("selected Telegram exit is unavailable")
	case effective == policy.SystemSource:
		return 0, nil
	default:
		return plan.Resolve(path), nil
	}
}

func (p *Panel) telegramPath(via string) any {
	path, _ := p.documents().Object(telegramPathFile)
	if path["Chosen"] == via && routeid.Valid(data.String(path[keyVia])) {
		delete(path, "Chosen")
		return path
	}

	return nil
}

func telegramErrorContains(err error, code int, text string) bool {
	var response telegram.APIError
	return errors.As(err, &response) && response.Code == code && strings.Contains(strings.ToLower(response.Description), text)
}

func tgVia(cfg data.Object) string {
	return data.Or(data.String(cfg[keyVia]), policy.OutboundDirect)
}

func telegramView(raw data.Object) data.Object {
	view := data.Object{}

	for k, v := range raw {
		if k != keyToken && k != "backup_pw" {
			view[k] = v
		}
	}

	view["control_chat_supported"] = true
	if raw["control"] == true && telegramControlChat(raw) == "" {
		view["control"] = false
	}

	token := data.String(raw[keyToken])

	view["has_token"], view["token_set"] = token != "", token != ""
	if telegram.ValidToken(token) {
		number, _, _ := strings.Cut(token, ":")
		view["token_hint"] = number + ":…" + token[len(token)-4:]
	}

	view["has_backup_pw"], view["backup_pw_set"] = data.String(raw["backup_pw"]) != "", data.String(raw["backup_pw"]) != ""

	return view
}

func applyTelegramSettings(st, b data.Object) error {
	for _, key := range []string{keyChatID, "control_chat_id"} {
		if _, ok := chatlink.ParseChatID(b[key]); !ok {
			return invalid("err.bad_value", key)
		}
	}

	tg := objectAt(objectAt(st, keySettings), "telegram")

	previous := backupTelegramConfiguration(tg)
	previousControlChat := chatlink.ChatID(tg["control_chat_id"])

	legacyControl := tg["control"] == true && telegramControlChat(tg) == ""
	if legacyControl {
		tg["control"] = false
	}

	for k, v := range b {
		if (k == keyToken || k == "backup_pw") && data.String(v) == "" {
			continue
		}

		tg[k] = v
	}

	if b["backup_pw_clear"] == true {
		delete(tg, "backup_pw")
	}

	delete(tg, "backup_pw_clear")

	if token := data.String(tg[keyToken]); token != "" && !telegram.ValidToken(token) {
		return invalid("err.bad_value", keyToken)
	}

	if via := policy.CanonicalOutbound(data.String(tg[keyVia])); via != "" {
		if via == policy.OutboundBlock || !outboundOK(st, via) {
			return invalid("err.bad_outbound", keyVia)
		}

		tg[keyVia] = via
	}

	if tg["control"] == true && telegramControlChat(tg) == "" {
		if !legacyControl || chatlink.ChatID(tg["control_chat_id"]) != previousControlChat {
			return invalid("tg.private_control_chat_required", "control_chat_id")
		}
		// A browser may resubmit the saved legacy flag with a notification edit.
		tg["control"] = false
	}

	if telegramBackupRevision(tg) == "" || previous != backupTelegramConfiguration(tg) {
		tg[telegramBackupRevisionKey] = data.Token(opstate.TelegramBackupRevisionBytes)
		delete(tg, "backup_attempt")
	}

	return nil
}

func (p *Panel) telegramPaths(state data.Object, n network, via string, backupFallback *bool) ([]string, string) {
	paths := []string{via}

	var preferredFallback string

	cfg := data.Map(data.Map(state[keySettings])["telegram"])

	fallback := cfg[keyFallback] != false
	if backupFallback != nil {
		fallback = *backupFallback
	}

	if fallback {
		alternates := []string{}

		for id, e := range n.plan.Exits {
			if e.Up && id != via {
				alternates = append(alternates, id)
			}
		}

		slices.Sort(alternates)
		paths = append(paths, alternates...)

		if last, ok := p.telegramPath(via).(data.Object); ok {
			used := data.String(last[keyVia])
			if slices.Contains(alternates, used) && data.Now()-data.Number(last["since"]) < telegramFallbackGrace.Seconds() {
				preferredFallback = used
				paths = append([]string{used}, slices.DeleteFunc(paths, func(path string) bool { return path == used })...)
			}
		}
	}

	return paths, preferredFallback
}
