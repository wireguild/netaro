// Package chatlink coordinates Telegram chat discovery and polling.
package chatlink

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wireguild/netaro/internal/data"
)

// DiscoveryCommand starts chat discovery in a Telegram conversation.
const DiscoveryCommand = "/netaro_code"

const (
	telegramFindTTL         = 10 * time.Minute
	challengePrefix         = "NETARO-"
	maxPendingChallenges    = 32
	allowedClockSkewSeconds = int64(time.Minute / time.Second)
)

// Registry tracks pending chat discovery requests and active Telegram polls. Its zero value
// is ready to use.
type Registry struct {
	telegramFindMu sync.Mutex
	telegramFind   map[string]*telegramChallenge
	telegramPollMu sync.Mutex
	telegramPolls  map[string]bool
}

type telegramChallenge struct {
	session, token, via, username string
	start                         time.Time
	chat                          data.Object
}

// Begin creates a short-lived discovery challenge. It returns false when the registry has
// reached capacity.
func (p *Registry) Begin(session, hash, via, username string) (string, bool) {
	code := challengePrefix + data.Token(8)

	p.telegramFindMu.Lock()
	if p.telegramFind == nil {
		p.telegramFind = make(map[string]*telegramChallenge)
	}

	now := time.Now()
	for key, existing := range p.telegramFind {
		if now.Sub(existing.start) >= telegramFindTTL || existing.session == session && existing.token == hash {
			delete(p.telegramFind, key)
		}
	}

	if len(p.telegramFind) >= maxPendingChallenges {
		p.telegramFindMu.Unlock()
		return "", false
	}

	p.telegramFind[code] = &telegramChallenge{session: session, token: hash, via: via, username: username, start: now}
	p.telegramFindMu.Unlock()

	return code, true
}

// BeginPoll acquires the polling slot for bot and reports whether it was available.
func (p *Registry) BeginPoll(bot string) bool {
	p.telegramPollMu.Lock()
	defer p.telegramPollMu.Unlock()

	if p.telegramPolls[bot] {
		return false
	}

	if p.telegramPolls == nil {
		p.telegramPolls = make(map[string]bool)
	}

	p.telegramPolls[bot] = true

	return true
}

// EndPoll releases the polling slot for bot.
func (p *Registry) EndPoll(bot string) {
	p.telegramPollMu.Lock()
	delete(p.telegramPolls, bot)
	p.telegramPollMu.Unlock()
}

// Result returns the pending or expired state, or consumes and returns a completed discovery
// result.
func (p *Registry) Result(code, session, token, via string) data.Object {
	p.telegramFindMu.Lock()
	defer p.telegramFindMu.Unlock()

	ch := p.telegramFind[code]
	if ch == nil || ch.session != session || ch.token != token || ch.via != via {
		return data.Object{"expired": true}
	}

	if time.Since(ch.start) >= telegramFindTTL {
		delete(p.telegramFind, code)
		return data.Object{"expired": true}
	}

	if ch.chat == nil {
		return data.Object{"pending": true}
	}

	delete(p.telegramFind, code)

	return ch.chat
}

// Observe handles a discovery command and records its chat if the update matches a pending
// request.
func (p *Registry) Observe(token string, update data.Object, linked map[string]string) bool {
	message := data.Map(update["message"])
	if message == nil {
		message = data.Map(update["channel_post"])
	}

	fields := strings.Fields(data.String(message["text"]))
	if len(fields) != 2 || !strings.HasPrefix(fields[1], challengePrefix) || data.Map(message["from"])["is_bot"] == true {
		return false
	}

	cmd, username, _ := strings.Cut(fields[0], "@")
	if !strings.EqualFold(cmd, DiscoveryCommand) {
		return false
	}

	p.telegramFindMu.Lock()
	defer p.telegramFindMu.Unlock()

	ch := p.telegramFind[fields[1]]
	date := int64(data.Number(message["date"]))

	now := time.Now()
	if ch != nil && ch.token == token && ch.chat == nil && now.Sub(ch.start) < telegramFindTTL &&
		date >= ch.start.Unix() && date <= now.Unix()+allowedClockSkewSeconds &&
		(username == "" || ch.username == "" || strings.EqualFold(username, ch.username)) {
		ch.chat = detectionChat(update, linked)
	}

	return true
}

// ChatID normalizes a textual or numeric Telegram chat ID to a string.
func ChatID(value any) string {
	id, _ := ParseChatID(value)
	return id
}

// ParseChatID distinguishes an unset chat from a malformed numeric ID.
func ParseChatID(value any) (string, bool) {
	if value == nil {
		return "", true
	}

	if s, ok := value.(string); ok {
		return s, true
	}

	n, ok := data.Integer(value)
	if !ok || n == 0 {
		return "", ok
	}

	return strconv.FormatInt(n, 10), true
}

func detectionChat(update data.Object, linked map[string]string) data.Object {
	if update["callback_query"] != nil {
		return nil
	}

	message := data.Map(update["message"])
	if message == nil {
		message = data.Map(update["channel_post"])
	}

	if message == nil {
		message = data.Map(update["my_chat_member"])
	}

	chat := data.Map(message["chat"])

	id := ChatID(chat["id"])
	if id == "" || linked[id] != "" {
		return nil
	}

	cmd, arg, _ := strings.Cut(strings.TrimSpace(data.String(message["text"])), " ")

	cmd, _, _ = strings.Cut(cmd, "@")
	if strings.EqualFold(cmd, "/start") && strings.TrimSpace(arg) != "" {
		return nil
	}

	name := strings.TrimSpace(data.String(chat["first_name"]) + " " + data.String(chat["last_name"]))

	return data.Object{"id": id, "title": data.Or(data.String(chat["title"]), name, data.String(chat["username"]))}
}
