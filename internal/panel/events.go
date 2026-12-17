package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wireguild/netaro/internal/data"
	"github.com/wireguild/netaro/internal/opstate"
	panelbot "github.com/wireguild/netaro/internal/panel/bot"
	"github.com/wireguild/netaro/internal/panel/chatlink"
	"github.com/wireguild/netaro/internal/router"
	"github.com/wireguild/netaro/internal/telegram"
)

const eventsFile = "events.json"

const (
	eventStageFailure   = "failure"
	eventStageFallback  = "fallback"
	eventStageRecovered = "recovered"

	eventIDBytes      = 9
	eventHistoryLimit = 100
)

const defaultProductName = "Netaro"

type panelEvent struct {
	ID        string      `json:"id"`
	Incident  string      `json:"incident,omitempty"`
	Entity    string      `json:"entity,omitempty"`
	Operation string      `json:"operationId,omitempty"`
	Stage     string      `json:"stage,omitempty"`
	Command   string      `json:"command,omitempty"`
	Code      string      `json:"code,omitempty"`
	Params    data.Object `json:"params,omitempty"`
	At        float64     `json:"t"`
	Kind      string      `json:"kind"`
	Level     string      `json:"level"`
	Text      string      `json:"msg"`
	Peer      string      `json:"peer,omitempty"`
	Hint      string      `json:"hint,omitempty"`
	Changes   data.Object `json:"changes,omitempty"`
	Source    string      `json:"source,omitempty"`
	Sent      []string    `json:"sent,omitempty"`
	Pending   bool        `json:"pending,omitempty"`
	Attempts  int         `json:"attempts,omitempty"`
	Retry     float64     `json:"retry,omitempty"`
}

type eventState struct {
	// Overflow retains pending deliveries evicted from the bounded UI history.
	// Both slices share one atomic document, including retry checkpoints.
	Overflow []panelEvent `json:"overflow,omitempty"`
	Events   []panelEvent `json:"events"`
	Error    string       `json:"error,omitempty"`
	Month    string       `json:"month,omitempty"`
}

func (log *eventState) prepend(event panelEvent, cfg data.Object, recovery bool) {
	log.prepare(&event, cfg, recovery)
	log.prependBatch([]panelEvent{event})
}

func (log *eventState) prepare(event *panelEvent, cfg data.Object, recovery bool) {
	event.ID, event.At = data.Token(eventIDBytes), data.Now()

	event.Pending = event.Kind != clientConfigurationEvent && event.Stage != opstate.Running && cfg[keyEnabled] == true && (data.Map(cfg[keyEvents])[event.Kind] != false || event.Peer != "" && cfg[keyClients] != false)
	if event.Entity != "" {
		if !recovery {
			event.Incident = event.ID
		} else {
			for _, old := range log.Events {
				if old.Kind == event.Kind && old.Entity == event.Entity {
					if old.Stage != eventStageRecovered && old.Level != keyInfo {
						event.Incident = old.Incident
					}

					break
				}
			}
		}
	}
}

// prependBatch consumes events in creation order.
func (log *eventState) prependBatch(events []panelEvent) {
	slices.Reverse(events)
	events = append(events, log.Events...)

	keep := min(eventHistoryLimit, len(events))
	for _, e := range slices.Backward(events[keep:]) {
		if e.Pending {
			log.Overflow = append(log.Overflow, e)
		}
	}

	log.Events = events[:keep:keep]
}

func (p *Panel) eventView(includeRows bool) ([]data.Object, any, int) {
	state, _ := p.loadEvents()
	items := []data.Object{}
	n := len(state.Overflow)

	for _, e := range state.Events {
		if e.Pending {
			n++
		}

		if !includeRows {
			continue
		}

		row := data.Object{"id": e.ID, "t": e.At, "msg": e.Text, "level": e.Level, keyKind: e.Kind, "incidentId": e.Incident, "stage": e.Stage}
		if e.Kind == keyExit || e.Kind == keyServer {
			row["entity"] = e.Entity
		} else if e.Kind == keyClients && e.Peer != "" {
			row["entity"] = peerID(e.Peer)
		}

		items = append(items, row)
	}

	var err any
	if state.Error != "" {
		err = state.Error
	}

	return items, err, n
}

func (p *Panel) deliverEvents(ctx context.Context, cfg data.Object) {
	token, via := data.String(cfg[keyToken]), tgVia(cfg)
	if !telegram.ValidToken(token) {
		return
	}

	state, err := p.loadEvents()
	if err != nil {
		slog.WarnContext(ctx, "read event journal for delivery", slog.Any("error", err))
		return
	}

	queue := slices.Concat(state.Overflow, state.Events)
	if !slices.ContainsFunc(queue, func(e panelEvent) bool { return e.Pending && e.Retry <= data.Now() }) {
		return
	}

	bot := p.botState()
	st := p.store.Snapshot()
	name := data.Or(data.String(data.Map(st[keySettings])[keyPanelName]), p.publicHost(st), defaultProductName)

	for _, event := range queue {
		if !event.Pending || event.Retry > data.Now() {
			continue
		}

		chats := p.eventChats(event, st, cfg, bot, token, name)

		var sendErr error

		sent := []string{}

		for dest, body := range chats {
			if slices.Contains(event.Sent, dest) {
				continue
			}

			const sendTimeout = 12 * time.Second

			job, stop := context.WithTimeout(ctx, sendTimeout)
			_, err := p.tgRequest(job, token, "sendMessage", body, via)

			stop()

			if err != nil {
				sendErr = err
			} else {
				sent = append(sent, dest)
			}
		}

		p.eventMu.Lock()

		log, err := p.loadEvents()
		if err != nil {
			p.eventMu.Unlock()
			slog.WarnContext(ctx, "read event journal to record delivery", slog.Any("error", err))

			return
		}

		log.recordDelivery(event.ID, sent, sendErr)

		err = p.writeEvents(log)
		p.eventMu.Unlock()

		if err != nil || sendErr != nil || ctx.Err() != nil {
			return
		}
	}
}

func (log *eventState) recordDelivery(id string, sent []string, sendErr error) {
	for _, group := range [][]panelEvent{log.Events, log.Overflow} {
		for i := range group {
			e := &group[i]
			if e.ID != id {
				continue
			}

			const (
				maxDeliveryAttempts = 8
				retryStepSeconds    = 30
				maxRetrySteps       = 30
				maxRetryShift       = 5
				maxRetryAge         = 24 * time.Hour
			)

			e.Attempts++
			e.Sent = append(e.Sent, sent...)

			if sendErr != nil {
				log.Error = sendErr.Error()
				e.Retry = data.Now() + float64(retryStepSeconds*min(maxRetrySteps, 1<<min(maxRetryShift, e.Attempts)))
				e.Pending = e.Attempts < maxDeliveryAttempts && data.Now()-e.At < maxRetryAge.Seconds()
			} else {
				e.Pending = false
				e.Sent = nil
				log.Error = ""
			}

			if !e.Pending {
				log.Overflow = slices.DeleteFunc(log.Overflow, func(item panelEvent) bool { return item.ID == id })
			}

			return
		}
	}
}

func (p *Panel) reminder(event panelEvent, st data.Object, chat, lang string) url.Values {
	n := p.current()

	limit := data.Map(data.Map(st[keyLimits])[event.Peer])
	if n.config == nil || limit == nil {
		return nil
	}

	peer := canonicalClientPeer(n.config, event.Peer)
	if peer == nil {
		return nil
	}

	account := data.Map(data.Map(p.readTraffic()[keyClients])[event.Peer])

	text := botReminderText(event.Hint, lang, peer.Enabled, limit, account, data.Now())
	if event.Hint == "" {
		text = event.Text
	}

	if text == "" {
		return nil
	}

	fields := url.Values{keyChatID: {chat}, keyText: {text}}
	if button := miniButton(p.shareBase(st), panelbot.Text(lang, "b_app", "Open Netaro")); button != nil {
		fields.Set(keyReplyMarkup, launchMarkup(button))
	}

	return fields
}

func (p *Panel) observe(prev, next network) {
	if prev.at == 0 {
		if next.issue == nil && next.config != nil {
			p.recoverPersistedVPNIncident()
		}

		return
	}

	if prev.issue == nil && next.issue != nil {
		p.addHealthEvent(keyServer, "awg", keyError, "AmneziaWG server is unavailable.", false)
	}

	if prev.issue != nil && next.issue == nil && next.config != nil {
		p.addHealthEvent(keyServer, "awg", keyInfo, "AmneziaWG server is available again.", true)
	}

	for id, exit := range next.plan.Exits {
		old, ok := prev.plan.Exits[id]
		if !ok || exit.State == router.ExitDisabled {
			continue
		}

		name := data.Or(data.String(next.plan.Options[id][keyName]), id)

		if old.Up != exit.Up {
			if exit.Up {
				p.addHealthEvent(keyExit, id, keyInfo, name+" is available.", true)
			} else {
				p.addHealthEvent(keyExit, id, keyWarn, name+" is unavailable.", false)
			}
		}

		before, after := effectiveExitID(prev.plan, id), effectiveExitID(next.plan, id)
		if !exit.Up && before != after && after != id && after != "" {
			label := data.Or(data.String(next.plan.Options[after][keyName]), after)
			p.appendEvent(panelEvent{
				Kind: keyExit, Entity: id, Level: keyWarn, Stage: eventStageFallback,
				Text: name + " traffic moved to " + label + ".",
			}, true)
		}
	}

	for ip, source := range next.plan.Sources {
		old := prev.plan.Sources[ip]
		if source.State == old.State {
			continue
		}

		switch {
		case source.State == router.SourceFailed:
			p.addEvent(keyExit, keyError, "Outgoing address "+ip+" stopped working. Traffic through it is blocked.")
		case source.State == router.SourceOK && old.State == router.SourceFailed:
			p.addEvent(keyExit, keyInfo, "Outgoing address "+ip+" is working again.")
		case source.FirstFailure:
			p.addEvent(keyExit, keyWarn, "Could not verify the outgoing address "+ip+".")
		}
	}

	for ip, addr := range next.plan.Incoming {
		if addr.FirstFailure {
			p.addEvent(keyExit, keyWarn, "Could not verify the incoming address "+ip+".")
		}
	}
}

// Reconciliation starts with no in-memory history after a manager restart.
// Close an outstanding journal incident only after observing a healthy VPN.
func (p *Panel) recoverPersistedVPNIncident() {
	cfg := p.telegramSettings()
	p.eventMu.Lock()
	defer p.eventMu.Unlock()

	log, err := p.loadEvents()
	if err != nil {
		slog.Warn("read event journal for VPN recovery", slog.Any("error", err))
		return
	}

	for _, event := range log.Events {
		if event.Kind != keyServer || event.Entity != "awg" {
			continue
		}

		if event.Stage == eventStageFailure {
			log.prepend(panelEvent{
				Kind: keyServer, Entity: "awg", Level: keyInfo,
				Text: "AmneziaWG server is available again.", Stage: eventStageRecovered,
			}, cfg, true)
			_ = p.writeEvents(log)
		}

		return
	}
}

func (p *Panel) recordClientEvents(auto map[string]string, reset map[string]bool, warnings map[string]data.Object, names map[string]data.Object) {
	if len(auto)+len(warnings) == 0 {
		return
	}

	batch := make([]panelEvent, 0, len(auto)+len(warnings))
	add := func(level, text, peer, hint string) {
		batch = append(batch, panelEvent{Kind: keyClients, Level: level, Text: text, Peer: peer, Hint: hint})
	}

	for pk, w := range warnings {
		name := data.Or(data.String(names[pk][keyTableClientName]), pkLabel(pk))
		if w["exp_warned"] != nil {
			add(keyWarn, name+" reaches the expiration date within three days.", pk, "rm_expiring")
		}

		if w["quota_warned"] != nil {
			add(keyWarn, name+" used 90% of the traffic limit.", pk, "rm_quota_warn")
		}
	}

	for pk, reason := range auto {
		name := data.Or(data.String(names[pk][keyTableClientName]), pkLabel(pk))
		msg := name + " is active again."
		level := keyInfo

		hint := ""
		if reset[pk] {
			hint = "rm_quota_reset"
		}

		if reason == autoOffExpired {
			msg, level, hint = name+" reached the expiration date.", keyWarn, "rm_expired"
		}

		if strings.HasPrefix(reason, autoOffQuotaPrefix) {
			msg, level, hint = name+" reached the traffic limit.", keyWarn, "rm_quota"
		}

		add(level, msg, pk, hint)
	}

	if len(batch) == 0 {
		return
	}

	cfg := p.telegramSettings()
	p.eventMu.Lock()
	defer p.eventMu.Unlock()

	log, err := p.loadEvents()
	if err != nil {
		slog.Warn("read event journal before client batch", slog.Any("error", err))
		return
	}

	for i := range batch {
		log.prepare(&batch[i], cfg, false)
	}

	log.prependBatch(batch)
	_ = p.writeEvents(log)
}

func (p *Panel) monthlyReport() {
	cfg := p.telegramSettings()
	if data.Map(cfg[keyEvents])["monthly"] != true {
		return
	}

	current := month()

	p.eventMu.Lock()
	defer p.eventMu.Unlock()

	log, err := p.loadEvents()
	if err != nil {
		slog.Warn("read event journal for monthly report", slog.Any("error", err))
		return
	}

	if log.Month == current {
		return
	}

	previous := log.Month

	log.Month = current
	if previous == "" {
		_ = p.writeEvents(log)
		return
	}

	traffic, err := p.trafficForUpdate()
	if err != nil {
		slog.Warn("read traffic history for monthly report", slog.Any("error", err))
		return
	}

	pair := data.Map(data.Map(traffic[keyServer])[keyTrafficMonths])[previous]

	a, b := sumPair(pair)
	if pair == nil {
		for _, raw := range data.Map(traffic[keyClients]) {
			rx, tx := sumPair(data.Map(data.Map(raw)[keyTrafficMonths])[previous])
			a, b = a+rx, b+tx
		}
	}

	log.prepend(panelEvent{
		Kind: "monthly", Level: keyInfo,
		Text: fmt.Sprintf("%s traffic: %s uploaded, %s downloaded.", previous, formatBytes(a), formatBytes(b)),
	}, cfg, false)
	_ = p.writeEvents(log)
}

func (p *Panel) addEvent(kind, level, text string) {
	p.addEventWithHint(kind, level, text, "", "")
}

func (p *Panel) addEventWithHint(kind, level, text, peer, hint string) {
	p.appendEvent(panelEvent{Kind: kind, Level: level, Text: text, Peer: peer, Hint: hint}, false)
}

func (p *Panel) addHealthEvent(kind, entity, level, text string, recovery bool) {
	stage := eventStageFailure
	if recovery {
		stage = eventStageRecovered
	}

	p.appendEvent(panelEvent{Kind: kind, Entity: entity, Level: level, Text: text, Stage: stage}, recovery)
}

func (p *Panel) appendEvent(event panelEvent, recovery bool) {
	cfg := p.telegramSettings()
	p.eventMu.Lock()
	defer p.eventMu.Unlock()

	log, err := p.loadEvents()
	if err != nil {
		slog.Warn("read event journal before appending", slog.Any("error", err))
		return
	}

	if alerts := p.protection.notifications.Load(); alerts != nil && *alerts != nil && (event.Kind == "protection" || event.Kind == "login") {
		cfg = nil
	}

	log.prepend(event, cfg, recovery)
	_ = p.writeEvents(log)
}

func (p *Panel) loadEvents() (eventState, error) {
	raw, err := p.documents().Read(eventsFile)
	if errors.Is(err, os.ErrNotExist) {
		return eventState{}, nil
	}

	if err != nil {
		return eventState{}, err
	}

	var log *eventState
	if err := json.Unmarshal(raw, &log); err != nil {
		return eventState{}, err
	}

	if log == nil {
		return eventState{}, errors.New("expected an event journal object")
	}

	return *log, nil
}

func (p *Panel) writeEvents(log eventState) error {
	err := p.documents().Write(eventsFile, log)
	if err != nil {
		slog.Warn("write event journal", slog.Any("error", err))
	}

	return err
}

func (p *Panel) eventsPath() string { return filepath.Join(p.cfg.DataDir, eventsFile) }

func (p *Panel) eventChats(event panelEvent, st, cfg data.Object, bot panelbot.Session, token, name string) map[string]url.Values {
	chats := map[string]url.Values{}
	if id := chatlink.ChatID(cfg[keyChatID]); id != "" && data.Map(cfg[keyEvents])[event.Kind] != false {
		chats[id] = url.Values{keyChatID: {id}, keyText: {name + "\n" + event.Text}}
	}

	if event.Peer != "" && cfg[keyClients] != false && bot.TokenHash == botHash(token) {
		shares := data.Map(st[keyShares])
		matches := func(link string) bool { return data.Map(shares[link])["pk"] == event.Peer }

		for chat, share := range bot.Links {
			if chats[chat] != nil || (!matches(share) && !slices.ContainsFunc(bot.OtherLinks[chat], matches)) {
				continue
			}

			fields := p.reminder(event, st, chat, bot.Languages[chat])
			if fields != nil {
				chats[chat] = fields
			}
		}
	}

	return chats
}

func botReminderText(hint, lang string, enabled bool, limit, account data.Object, now float64) string {
	exp, quota := data.Number(limit[keyExpires]), data.Number(limit[keyQuota])
	period, _, used := limitUsage(limit, account, month())

	switch hint {
	case "rm_expiring":
		if enabled && exp > now && exp-now <= float64(limitWarningSeconds) {
			return panelbot.Text(lang, hint, "", "{date}", time.Unix(int64(exp), 0).UTC().Format(time.DateOnly),
				"{days}", strconv.Itoa(int(math.Ceil((exp-now)/float64(secondsPerDay)))))
		}
	case "rm_quota_warn":
		if enabled && quota > 0 && used >= quota*limitWarningShare && used < quota {
			return panelbot.Text(lang, hint, "", "{used}", formatBytes(used), "{quota}", formatBytes(quota))
		}
	case "rm_expired":
		if !enabled && exp > 0 && exp <= now {
			return panelbot.Text(lang, hint, "")
		}
	case "rm_quota":
		if !enabled && quota > 0 && used >= quota {
			return panelbot.Text(lang, hint+"_"+period, "", "{quota}", formatBytes(quota))
		}
	case "rm_quota_reset":
		if enabled {
			return panelbot.Text(lang, hint, "")
		}
	}

	return ""
}
