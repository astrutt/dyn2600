package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

// Bot is the IRC front desk: people on the network /msg it to claim a
// hostname and receive an update token. Being on the network is the gate;
// after that the token is the proof of ownership.
type Bot struct {
	cfg      *Config
	store    *Store
	reserved map[string]bool

	// session state, touched only by the session goroutine
	nick    string
	out     chan string
	pending map[string]*whois // lower-case nick -> WHOIS in flight
	cmdLim  *limiter
}

type whois struct {
	account string
	started time.Time
	then    []func(account string)
}

func NewBot(cfg *Config, store *Store, reserved map[string]bool) *Bot {
	return &Bot{cfg: cfg, store: store, reserved: reserved, cmdLim: newLimiter(0.5, 6)}
}

// Run keeps the bot connected until ctx is cancelled.
func (b *Bot) Run(ctx context.Context) {
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := b.session(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 5*time.Minute {
			backoff = 5 * time.Second
		}
		log.Printf("irc: disconnected (%v), reconnecting in %s", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

func (b *Bot) session(ctx context.Context) error {
	c := b.cfg.IRC
	d := &net.Dialer{Timeout: 20 * time.Second}
	var conn net.Conn
	var err error
	if c.TLS {
		host, _, _ := net.SplitHostPort(c.Server)
		conn, err = tls.DialWithDialer(d, "tcp", c.Server, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", c.Server)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	log.Printf("irc: connected to %s", c.Server)

	b.nick = c.Nick
	b.pending = map[string]*whois{}
	b.out = make(chan string, 512)
	done := make(chan struct{})
	defer close(done)

	// Writer: a short burst, then one line every 700 ms, so the server
	// never drops us for flooding.
	go func() {
		budget, last := 5.0, time.Now()
		for {
			select {
			case <-done:
				return
			case line := <-b.out:
				budget = min(5, budget+time.Since(last).Seconds()/0.7)
				last = time.Now()
				if budget < 1 {
					time.Sleep(700 * time.Millisecond)
				} else {
					budget--
				}
				conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, err := conn.Write([]byte(line + "\r\n")); err != nil {
					conn.Close()
					return
				}
			}
		}
	}()

	lines := make(chan string, 64)
	readErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 8192), 8192)
		for sc.Scan() {
			select {
			case lines <- sc.Text():
			case <-done:
				return
			}
		}
		err := sc.Err()
		if err == nil {
			err = errors.New("connection closed")
		}
		readErr <- err
	}()

	if c.Password != "" {
		b.raw("PASS " + c.Password)
	}
	b.raw("NICK " + b.nick)
	b.raw(fmt.Sprintf("USER %s 0 * :%s", c.User, c.Realname))

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastRx, pinged := time.Now(), false
	for {
		select {
		case <-ctx.Done():
			conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			conn.Write([]byte("QUIT :shutting down\r\n"))
			return ctx.Err()
		case err := <-readErr:
			return err
		case line := <-lines:
			lastRx, pinged = time.Now(), false
			if err := b.handle(parseIRC(line)); err != nil {
				return err
			}
		case now := <-tick.C:
			for nick, w := range b.pending {
				if now.Sub(w.started) > 6*time.Second {
					b.finishWhois(nick)
				}
			}
			switch idle := now.Sub(lastRx); {
			case idle > 4*time.Minute:
				return errors.New("ping timeout")
			case idle > 2*time.Minute && !pinged:
				pinged = true
				b.raw("PING :dyn")
			}
		}
	}
}

// raw queues one protocol line. CR/LF are stripped so nothing a user typed
// can smuggle in a second command.
func (b *Bot) raw(line string) {
	line = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(line)
	if len(line) > 480 {
		line = line[:480]
	}
	select {
	case b.out <- line:
	default:
		log.Printf("irc: send queue full, dropped a line")
	}
}

func (b *Bot) notice(nick, format string, a ...any) {
	b.raw("NOTICE " + nick + " :" + fmt.Sprintf(format, a...))
}

type ircMsg struct {
	nick, user, host string
	cmd              string
	params           []string
}

func parseIRC(line string) ircMsg {
	var m ircMsg
	line = strings.TrimRight(line, "\r\n")
	if strings.HasPrefix(line, "@") { // IRCv3 tags
		_, line, _ = strings.Cut(line, " ")
		line = strings.TrimLeft(line, " ")
	}
	if strings.HasPrefix(line, ":") {
		var prefix string
		prefix, line, _ = strings.Cut(line[1:], " ")
		m.nick = prefix
		if n, rest, ok := strings.Cut(prefix, "!"); ok {
			m.nick = n
			m.user, m.host, _ = strings.Cut(rest, "@")
		}
	}
	for line != "" {
		line = strings.TrimLeft(line, " ")
		if strings.HasPrefix(line, ":") {
			m.params = append(m.params, line[1:])
			break
		}
		var p string
		p, line, _ = strings.Cut(line, " ")
		if p != "" {
			m.params = append(m.params, p)
		}
	}
	if len(m.params) > 0 {
		m.cmd = strings.ToUpper(m.params[0])
		m.params = m.params[1:]
	}
	return m
}

func (b *Bot) handle(m ircMsg) error {
	c := b.cfg.IRC
	switch m.cmd {
	case "PING":
		b.raw("PONG :" + strings.Join(m.params, " "))
	case "ERROR":
		return fmt.Errorf("server said: %s", strings.Join(m.params, " "))
	case "433", "432", "437": // nick in use / erroneous / unavailable
		b.nick += "_"
		if len(b.nick) > len(c.Nick)+4 {
			return errors.New("could not get a nickname")
		}
		b.raw("NICK " + b.nick)
	case "001":
		if len(m.params) > 0 {
			b.nick = m.params[0]
		}
		log.Printf("irc: registered as %s", b.nick)
		for _, p := range c.Perform {
			b.raw(p)
		}
		for _, ch := range c.Channels {
			b.raw("JOIN " + ch)
		}
	case "NICK":
		if strings.EqualFold(m.nick, b.nick) && len(m.params) > 0 {
			b.nick = m.params[0]
		}
	case "330": // <me> <nick> <account> :is logged in as
		if len(m.params) >= 3 {
			if w := b.pending[strings.ToLower(m.params[1])]; w != nil {
				w.account = m.params[2]
			}
		}
	case "318", "401": // end of WHOIS / no such nick
		if len(m.params) >= 2 {
			b.finishWhois(strings.ToLower(m.params[1]))
		}
	case "PRIVMSG":
		if len(m.params) < 2 || m.nick == "" || m.user == "" {
			return nil
		}
		target, text := m.params[0], strings.TrimSpace(m.params[1])
		if strings.HasPrefix(text, "\x01") { // CTCP
			return nil
		}
		if !strings.EqualFold(target, b.nick) {
			if f := strings.Fields(text); len(f) > 0 && strings.EqualFold(f[0], "!dyn") {
				b.raw(fmt.Sprintf("PRIVMSG %s :%s: free hostnames under %s — /msg %s help — %s",
					target, m.nick, strings.TrimSuffix(b.cfg.Zone.Name, "."), b.nick, b.cfg.HTTP.PublicURL))
			}
			return nil
		}
		if !b.cmdLim.take(strings.ToLower(m.host)) {
			return nil // flooding: stay quiet
		}
		fields := strings.Fields(text)
		if len(fields) == 0 {
			return nil
		}
		// Look up the services account (if the network has services)
		// before running anything, so limits and admin rights can use it.
		key := strings.ToLower(m.nick)
		w := b.pending[key]
		if w == nil {
			w = &whois{started: time.Now()}
			b.pending[key] = w
			b.raw("WHOIS " + m.nick)
		}
		if len(w.then) < 4 {
			w.then = append(w.then, func(account string) { b.command(m, account, fields) })
		}
	}
	return nil
}

func (b *Bot) finishWhois(key string) {
	w := b.pending[key]
	if w == nil {
		return
	}
	delete(b.pending, key)
	for _, fn := range w.then {
		fn(w.account)
	}
}

func (b *Bot) isAdmin(m ircMsg, account string) bool {
	mask := m.nick + "!" + m.user + "@" + m.host
	for _, a := range b.cfg.IRC.Admins {
		if acct, ok := strings.CutPrefix(a, "account:"); ok {
			if account != "" && strings.EqualFold(acct, account) {
				return true
			}
		} else if glob(a, mask) {
			return true
		}
	}
	return false
}

// ownerKey is what the per-user host limit counts against: the services
// account when there is one, otherwise the visible host.
func ownerKey(m ircMsg, account string) string {
	if account != "" {
		return "a:" + strings.ToLower(account)
	}
	return "h:" + strings.ToLower(m.host)
}

func when(t int64) string {
	if t == 0 {
		return "never"
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC")
}

func (b *Bot) command(m ircMsg, account string, f []string) {
	zone := strings.TrimSuffix(b.cfg.Zone.Name, ".")
	url := b.cfg.HTTP.PublicURL
	say := func(format string, a ...any) { b.notice(m.nick, format, a...) }
	admin := b.isAdmin(m, account)
	me := ownerKey(m, account)
	arg := func(i int) string {
		if len(f) > i {
			return f[i]
		}
		return ""
	}
	// name parses argument 1 as a hostname label.
	name := func() (string, bool) {
		n, ok := normalizeHost(arg(1), b.cfg.Zone.Name)
		if !ok {
			say("That is not a usable name. Use 3-32 letters, digits or hyphens, e.g. mybox")
		}
		return n, ok
	}
	// owns reports whether the caller may manage host n: same owner as at
	// registration, the right token as argument 2, or an admin.
	owns := func(n string) bool {
		h, err := b.store.Get(n)
		if err != nil {
			say("No such host, or it is not yours.")
			return false
		}
		// Without a services account a visible host proves little (shared
		// shells, web gateways), so then only the token counts.
		if admin || (account != "" && h.OwnerKey == me) || (arg(2) != "" && b.store.CheckToken(n, arg(2))) {
			return true
		}
		say("No such host, or it is not yours. Add your token: %s %s <token>", strings.ToLower(f[0]), n)
		return false
	}

	switch strings.ToLower(f[0]) {
	case "help", "?":
		say("Dynamic DNS for %s: your own name.%s, pointed at wherever you are.", b.cfg.IRC.Network, zone)
		say("  register <name>         claim name.%s and get an update token", zone)
		say("  list                    your hostnames")
		say("  info <name> <token>     current addresses and last update")
		say("  token <name> <token>    replace the token (the old one stops working)")
		say("  delete <name> <token>   give the name up")
		say("Then point any dyndns client at %s/nic/update — details at %s", url, url)
		if admin {
			say("Admin: adel <name> | block <name> | unblock <name> | owner <name> | stats")
		}

	case "register", "reg", "add", "claim":
		n, ok := name()
		if !ok {
			return
		}
		if b.reserved[n] {
			say("%s.%s is reserved. Pick another name.", n, zone)
			return
		}
		max := b.cfg.Limits.MaxHostsPerUser
		if admin {
			max = 0
		}
		token, err := b.store.Register(n, m.nick, account, m.user+"@"+m.host, me, max)
		switch {
		case errors.Is(err, ErrExists), errors.Is(err, ErrBlocked):
			say("%s.%s is not available. Pick another name.", n, zone)
		case errors.Is(err, ErrLimit):
			say("You already have %d hostnames, which is the limit. Delete one first (list, delete <name>).", max)
		case err != nil:
			log.Printf("irc: register %s: %v", n, err)
			say("Something went wrong on my side. Try again in a minute.")
		default:
			log.Printf("irc: %s!%s@%s (account %q) registered %s", m.nick, m.user, m.host, account, n)
			say("%s.%s is yours. Token: %s", n, zone, token)
			say("Keep the token secret; it is shown only once. To set your address now:")
			say("  curl '%s/nic/update?hostname=%s&password=%s'", url, n, token)
			say("Names that get no update for %d days are released.", b.cfg.Limits.ExpireDays)
		}

	case "list", "ls":
		hosts, err := b.store.ByOwner(me)
		if err != nil {
			say("Something went wrong on my side. Try again in a minute.")
			return
		}
		if account == "" { // no account: only names registered as exactly this nick!user@host
			var mine []Host
			for _, h := range hosts {
				if strings.EqualFold(h.OwnerNick, m.nick) && strings.EqualFold(h.OwnerMask, m.user+"@"+m.host) {
					mine = append(mine, h)
				}
			}
			hosts = mine
		}
		if len(hosts) == 0 {
			say("No hostnames registered from here. (If your nick or host changed, use: info <name> <token>)")
			return
		}
		for _, h := range hosts {
			say("%s.%s  %s  last update %s", h.Name, zone, addrs(h), when(h.Seen))
		}

	case "info", "status", "show":
		n, ok := name()
		if !ok || !owns(n) {
			return
		}
		h, _ := b.store.Get(n)
		say("%s.%s  %s  last update %s, last change %s, registered %s", h.Name, zone, addrs(h), when(h.Seen), when(h.Changed), when(h.Created))

	case "token", "regen", "rotate":
		n, ok := name()
		if !ok || !owns(n) {
			return
		}
		token, err := b.store.Rotate(n)
		if err != nil {
			say("Something went wrong on my side. Try again in a minute.")
			return
		}
		say("New token for %s.%s: %s  (the old one no longer works)", n, zone, token)

	case "delete", "del", "drop", "release":
		n, ok := name()
		if !ok || !owns(n) {
			return
		}
		if err := b.store.Delete(n); err != nil {
			say("Something went wrong on my side. Try again in a minute.")
			return
		}
		log.Printf("irc: %s!%s@%s deleted %s", m.nick, m.user, m.host, n)
		say("%s.%s is deleted.", n, zone)

	case "adel", "block", "unblock", "owner", "stats":
		if !admin {
			say("Unknown command. Try: help")
			return
		}
		b.adminCommand(m, f, say, name)

	default:
		say("Unknown command. Try: help")
	}
}

func (b *Bot) adminCommand(m ircMsg, f []string, say func(string, ...any), name func() (string, bool)) {
	zone := strings.TrimSuffix(b.cfg.Zone.Name, ".")
	cmd := strings.ToLower(f[0])
	if cmd == "stats" {
		st, err := b.store.Stats(24)
		if err != nil {
			say("error: %v", err)
			return
		}
		say("%d registered, %d live (%d v4, %d v6), %d changes and %d check-ins in 24 h, serial %d",
			st.Hosts, st.Live, st.WithV4, st.WithV6, st.Changes24h, st.Updates24h, st.Serial)
		return
	}
	n, ok := name()
	if !ok {
		return
	}
	var err error
	switch cmd {
	case "adel":
		if err = b.store.Delete(n); err == nil {
			say("%s.%s deleted.", n, zone)
		}
	case "block":
		if err = b.store.Block(n); err == nil {
			say("%s.%s removed and blocked from registration.", n, zone)
		}
	case "unblock":
		if err = b.store.Unblock(n); err == nil {
			say("%s.%s can be registered again.", n, zone)
		}
	case "owner":
		var h Host
		if h, err = b.store.Get(n); err == nil {
			say("%s.%s: nick %s, account %q, %s, %s, registered %s, last update %s, %d updates",
				n, zone, h.OwnerNick, h.OwnerAccount, h.OwnerMask, addrs(h), when(h.Created), when(h.Seen), h.Updates)
		}
	}
	if err != nil {
		say("%s: %v", n, err)
		return
	}
	if cmd != "owner" {
		log.Printf("irc: admin %s!%s@%s: %s %s", m.nick, m.user, m.host, cmd, n)
	}
}

func addrs(h Host) string {
	var a []string
	if h.IPv4 != "" {
		a = append(a, h.IPv4)
	}
	if h.IPv6 != "" {
		a = append(a, h.IPv6)
	}
	if len(a) == 0 {
		return "(no address yet)"
	}
	return strings.Join(a, " ")
}
