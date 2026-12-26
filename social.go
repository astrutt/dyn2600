package main

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Channel life: the bot greets newcomers, drops an occasional pointer to the
// service, keeps a small segment of the topic current and reports aggregate
// numbers. Everything here says only what the public status page already
// shows: counts, never hostnames, owners or addresses.

// mIRC formatting. Colours are always two digits so a digit that follows
// can never be read as part of the code, and every coloured run ends with a
// full reset for the same reason.
const (
	fmtBold  = "\x02"
	fmtReset = "\x0f"
	colGreen = "\x0303"
	colAmber = "\x0307"
	colTeal  = "\x0310"
	colGrey  = "\x0314"
	fmtSep   = " " + colGrey + "▸" + fmtReset + " "
)

func teal(s string) string { return colTeal + s + fmtReset }
func bold(s string) string { return fmtBold + s + fmtBold }

const (
	markOK   = colGreen + "✔" + fmtReset + " "
	markWarn = colAmber + "⚠" + fmtReset + " "
)

// stripFormat removes mIRC formatting, for channels and people that want
// plain text. The unicode stays.
func stripFormat(s string) string {
	if !strings.ContainsAny(s, "\x02\x03\x0f\x16\x1d\x1f") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 0x02, 0x0f, 0x16, 0x1d, 0x1f:
		case 0x03:
			digits := func() {
				for n := 0; n < 2 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'; n++ {
					i++
				}
			}
			digits()
			if i+2 < len(s) && s[i+1] == ',' && s[i+2] >= '0' && s[i+2] <= '9' {
				i++
				digits()
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// truncate cuts s to at most n bytes without splitting a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Tags usable in the texts below and in the config's own greetings, adverts
// and topic_text.
var tagReplacer = strings.NewReplacer(
	"{b}", fmtBold, "{c}", colTeal, "{g}", colGreen, "{o}", colAmber, "{/}", fmtReset, "{>}", fmtSep)

var defaultGreetings = []string{
	"👋 Welcome to {channel}, {b}{nick}{/}! Free hostnames for {network} folks{>}{c}{name}.{zone}{/}{>}/msg {bot} help",
	"✨ Hey {b}{nick}{/}, good to see you in {channel}. Need a name for your box?{>}{c}{name}.{zone}{/} is free{>}/msg {bot} help",
	"🌐 Hi {b}{nick}{/}! {network} hands out free dynamic DNS{>}{c}{name}.{zone}{/}{>}/msg {bot} help",
}

var defaultAdverts = []string{
	"🌐 Free hostnames for {network}{>}{c}yourname.{zone}{/}{>}/msg {bot} help{>}{url}",
	"🏠 Home IP keeps changing? Pin it to a name that follows you{>}/msg {bot} register {o}<name>{/}{>}{url}",
	"📡 {b}{live}{/} hostnames are live on {c}{zone}{/} right now. Want one?{>}/msg {bot} help",
	"🔧 {c}{zone}{/} works with ddclient, most routers, or one curl line in cron{>}{url}",
	"💡 Type {b}!dyn{/} here any time for a pointer, or {b}!dyn stats{/} for the numbers",
}

const defaultTopicText = "{zone} ▸ {live} live ▸ /msg {bot} help"

// The bot owns only this bracketed part of a topic; the rest is the
// channel's own and is left exactly as found.
const topicOpen, topicClose = "[🌐 ", "]"

const (
	greetDelay    = 4 * time.Second  // let a join settle before saying hello
	greetGap      = 20 * time.Second // at most one greeting per channel in this long
	joinWindow    = 15 * time.Second // more than joinBurst joins in this long is a netsplit healing
	joinBurst     = 3
	announceGap   = 10 * time.Minute // new registrations are batched to one line per this long
	slowTickEvery = 30 * time.Second
)

type pendingGreet struct {
	nick string
	at   time.Time
}

type chanState struct {
	name        string // as the server spells it
	joined      bool
	plain       bool // the channel refuses colour codes (+c)
	topic       string
	topicKnown  bool
	topicSet    time.Time // our last attempt
	topicDenied bool      // no rights to set it
	topicOptOut bool      // somebody took our segment out; leave it out
	lines       int       // what other people said since our last advert
	lastAd      time.Time
	lastGreet   time.Time
	joins       []time.Time
	greetQ      []pendingGreet
}

func isChannel(s string) bool { return strings.HasPrefix(s, "#") || strings.HasPrefix(s, "&") }

func (b *Bot) chanFor(name string) *chanState {
	key := strings.ToLower(name)
	st := b.chans[key]
	if st == nil {
		st = &chanState{name: name}
		b.chans[key] = st
	}
	return st
}

// socialOn reports whether the bot should be chatty in ch.
func (b *Bot) socialOn(ch string) bool {
	s := b.cfg.IRC.Social
	if !s.Enabled {
		return false
	}
	for _, c := range s.Channels {
		if strings.EqualFold(c, ch) {
			return true
		}
	}
	return len(s.Channels) == 0
}

// social calls fn for every channel the bot is in and may talk in.
func (b *Bot) social(fn func(*chanState)) {
	for _, st := range b.chans {
		if st.joined && b.socialOn(st.name) {
			fn(st)
		}
	}
}

func (b *Bot) chanSay(st *chanState, text string) {
	if st.plain || !*b.cfg.IRC.Colors {
		text = stripFormat(text)
	}
	b.raw("PRIVMSG " + st.name + " :" + text)
}

// fill expands a text's {placeholders}. nick may be empty.
func (b *Bot) fill(t string, channel, nick string) string {
	zone := strings.TrimSuffix(b.cfg.Zone.Name, ".")
	name := "yourname"
	if n, ok := normalizeHost(nick, b.cfg.Zone.Name); ok && !b.reserved[n] {
		name = n // their nick would work as a hostname: show them theirs
	}
	t = tagReplacer.Replace(t)
	return strings.NewReplacer(
		"{nick}", nick, "{name}", name, "{channel}", channel, "{zone}", zone,
		"{bot}", b.nick, "{url}", b.cfg.HTTP.PublicURL, "{network}", b.cfg.IRC.Network,
		"{live}", strconv.FormatInt(b.stats.Live, 10), "{hosts}", strconv.FormatInt(b.stats.Hosts, 10),
	).Replace(t)
}

func (b *Bot) refreshStats(now time.Time) bool {
	st, err := b.store.Stats(24)
	if err != nil {
		log.Printf("irc: stats: %v", err)
		return false
	}
	b.stats, b.statsAt = st, now
	return true
}

// ---- events -------------------------------------------------------------

func (b *Bot) onJoin(m ircMsg, ch string) {
	st, now := b.chanFor(ch), b.clock()
	if strings.EqualFold(m.nick, b.nick) {
		*st = chanState{name: ch, joined: true, plain: st.plain, topicSet: st.topicSet,
			topicOptOut: st.topicOptOut, lines: st.lines, lastAd: st.lastAd, lastGreet: st.lastGreet}
		if st.lastAd.IsZero() {
			st.lastAd = now // the first advert waits a full interval
		}
		return
	}
	s := b.cfg.IRC.Social
	if !b.socialOn(ch) || !*s.Greet {
		return
	}
	st.joins = append(st.joins, now)
	for _, g := range s.GreetIgnore {
		if glob(g, m.nick+"!"+m.user+"@"+m.host) {
			return
		}
	}
	st.greetQ = append(st.greetQ, pendingGreet{m.nick, now})
}

// onNames remembers who was already here when the bot arrived, so that
// turning greetings on does not welcome a room full of regulars.
func (b *Bot) onNames(ch, names string) {
	if !b.socialOn(ch) || !*b.cfg.IRC.Social.Greet {
		return
	}
	var nicks []string
	for _, n := range strings.Fields(names) {
		if n = strings.TrimLeft(n, "~&@%+"); n != "" {
			nicks = append(nicks, n)
		}
	}
	if err := b.store.MarkGreetedAll(nicks); err != nil {
		log.Printf("irc: greeted: %v", err)
	}
}

// onLeave drops a pending greeting for someone who is already gone. An empty
// ch means every channel (QUIT, NICK).
func (b *Bot) onLeave(nick, ch string) {
	for _, st := range b.chans {
		if ch != "" && !strings.EqualFold(st.name, ch) {
			continue
		}
		if strings.EqualFold(nick, b.nick) {
			st.joined, st.greetQ = false, nil
			continue
		}
		keep := st.greetQ[:0]
		for _, g := range st.greetQ {
			if !strings.EqualFold(g.nick, nick) {
				keep = append(keep, g)
			}
		}
		st.greetQ = keep
	}
}

func (b *Bot) onTopic(ch, topic, by string) {
	st := b.chanFor(ch)
	had := strings.Contains(st.topic, topicOpen)
	st.topic, st.topicKnown = topic, true
	if by != "" && !strings.EqualFold(by, b.nick) && had && !strings.Contains(topic, topicOpen) && !st.topicOptOut {
		st.topicOptOut = true
		log.Printf("irc: %s took the dyn segment out of the %s topic; leaving it out until restart", by, ch)
	}
}

// ---- timers -------------------------------------------------------------

// socialTick runs once a second from the session loop.
func (b *Bot) socialTick(now time.Time) {
	s := b.cfg.IRC.Social
	if !s.Enabled {
		return
	}
	b.social(func(st *chanState) { b.flushGreets(now, st) })

	if now.Sub(b.lastSlow) < slowTickEvery {
		return
	}
	prev := b.lastSlow
	b.lastSlow = now
	if !b.refreshStats(now) {
		return
	}
	if *s.Announce {
		b.announce(now)
	}
	if s.digestMin >= 0 && !prev.IsZero() && b.stats.Hosts > 0 {
		u := now.UTC()
		at := time.Date(u.Year(), u.Month(), u.Day(), s.digestMin/60, s.digestMin%60, 0, 0, time.UTC)
		if prev.Before(at) && !now.Before(at) {
			line := b.statsLine()
			b.social(func(st *chanState) {
				b.chanSay(st, line)
				st.lastAd = now // the digest stands in for an advert
			})
		}
	}
	b.social(func(st *chanState) {
		b.updateTopic(now, st)
		b.advertise(now, st)
	})
}

func (b *Bot) flushGreets(now time.Time, st *chanState) {
	recent := st.joins[:0]
	for _, t := range st.joins {
		if now.Sub(t) < joinWindow {
			recent = append(recent, t)
		}
	}
	st.joins = recent
	texts := b.cfg.IRC.Social.Greetings
	keep := st.greetQ[:0]
	for _, g := range st.greetQ {
		if now.Sub(g.at) < greetDelay {
			keep = append(keep, g)
			continue
		}
		if len(st.joins) > joinBurst || (!st.lastGreet.IsZero() && now.Sub(st.lastGreet) < greetGap) {
			continue // busy moment; they get their welcome another day
		}
		first, err := b.store.MarkGreeted(g.nick)
		if err != nil {
			log.Printf("irc: greeted: %v", err)
		}
		if !first {
			continue
		}
		st.lastGreet = now
		b.chanSay(st, b.fill(texts[b.greetIdx%len(texts)], st.name, g.nick))
		b.greetIdx++
	}
	st.greetQ = keep
}

func (b *Bot) advertise(now time.Time, st *chanState) {
	s := b.cfg.IRC.Social
	if s.AdvertHours <= 0 || st.lines < s.AdvertMinLines ||
		now.Sub(st.lastAd) < time.Duration(s.AdvertHours*float64(time.Hour)) {
		return
	}
	// Skip the "N hostnames are live" line while N is still unimpressive.
	for range s.Adverts {
		t := s.Adverts[b.adIdx%len(s.Adverts)]
		b.adIdx++
		if strings.Contains(t, "{live}") && b.stats.Live < 5 {
			continue
		}
		b.chanSay(st, b.fill(t, st.name, ""))
		st.lastAd, st.lines = now, 0
		return
	}
}

// milestone returns the biggest round number passed going from prev to cur,
// or 0.
func milestone(prev, cur int64) int64 {
	var hit int64
	for _, m := range []int64{10, 25, 50, 75, 100, 150, 200, 250, 300, 400, 500, 750, 1000} {
		if prev < m && m <= cur {
			hit = m
		}
	}
	if m := cur / 500 * 500; m > 1000 && prev < m {
		hit = m
	}
	return hit
}

// announce reports new registrations as a count, batched.
func (b *Bot) announce(now time.Time) {
	hosts := b.stats.Hosts
	if !b.haveHosts {
		b.haveHosts, b.lastHosts = true, hosts
	}
	if hosts > b.lastHosts {
		b.newHosts += hosts - b.lastHosts
	}
	b.lastHosts = hosts
	if b.newHosts == 0 || (!b.lastAnnounce.IsZero() && now.Sub(b.lastAnnounce) < announceGap) {
		return
	}
	var t string
	switch m := milestone(hosts-b.newHosts, hosts); {
	case m > 0:
		t = fmt.Sprintf("🎉 {c}{zone}{/} just passed {b}%d{/} hostnames. Thanks, {network}!{>}/msg {bot} help to claim yours", m)
	case b.newHosts == 1:
		t = "✨ A new hostname was just claimed on {c}{zone}{/}{>}{b}{hosts}{/} registered{>}/msg {bot} help to get yours"
	default:
		t = fmt.Sprintf("✨ %d new hostnames were just claimed on {c}{zone}{/}{>}{b}{hosts}{/} registered{>}/msg {bot} help to get yours", b.newHosts)
	}
	b.newHosts, b.lastAnnounce = 0, now
	b.social(func(st *chanState) { b.chanSay(st, b.fill(t, st.name, "")) })
}

// spark draws one bar per value.
func spark(v []int64) string {
	const bars = "▁▂▃▄▅▆▇█"
	var peak int64
	for _, n := range v {
		peak = max(peak, n)
	}
	var b strings.Builder
	for _, n := range v {
		i := 0
		if peak > 0 && n > 0 {
			i = 1 + int(n*6/peak)
		}
		b.WriteString(bars[i*3 : i*3+3])
	}
	return b.String()
}

// statsLine is the daily digest and the answer to "!dyn stats". It needs
// fresh b.stats.
func (b *Bot) statsLine() string {
	st := b.stats
	var checkins []int64
	for _, h := range st.Hours {
		checkins = append(checkins, h.Updates)
	}
	t := fmt.Sprintf("📊 {c}{zone}{/} last 24 h{>}{b}%d{/} hostnames live{>}%d address changes{>}%d check-ins {g}%s{/}",
		st.Live, st.Changes24h, st.Updates24h, spark(checkins))
	if st.Reg24h > 0 {
		t += fmt.Sprintf("{>}%d new", st.Reg24h)
	}
	return b.fill(t, "", "")
}

// mergeTopic puts seg into cur as the bot's bracketed segment, replacing a
// previous one or adding it at the end.
func mergeTopic(cur, seg string) string {
	block := topicOpen + seg + topicClose
	if i := strings.Index(cur, topicOpen); i >= 0 {
		if j := strings.Index(cur[i:], topicClose); j >= 0 {
			return cur[:i] + block + cur[i+j+len(topicClose):]
		}
		return cur[:i] + block
	}
	if strings.TrimSpace(cur) == "" {
		return block
	}
	return strings.TrimRight(cur, " ") + " " + block
}

func (b *Bot) updateTopic(now time.Time, st *chanState) {
	s := b.cfg.IRC.Social
	if !*s.Topic || !st.topicKnown || st.topicDenied || st.topicOptOut ||
		(!st.topicSet.IsZero() && now.Sub(st.topicSet) < time.Duration(s.TopicHours*float64(time.Hour))) {
		return
	}
	seg := strings.ReplaceAll(stripFormat(b.fill(s.TopicText, st.name, "")), topicClose, "")
	want := mergeTopic(st.topic, seg)
	if want == st.topic {
		return
	}
	st.topicSet = now
	if len(want) > b.topicLen {
		log.Printf("irc: %s topic has no room for the dyn segment (%d of %d bytes)", st.name, len(want), b.topicLen)
		return
	}
	b.raw("TOPIC " + st.name + " :" + want)
}
