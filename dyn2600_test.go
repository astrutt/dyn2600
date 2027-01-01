package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/miekg/dns"
)

const testSecret = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI="

func testConfig(t *testing.T) *Config {
	t.Helper()
	c := &Config{
		DataDir: t.TempDir(),
		Zone: ZoneConfig{Name: "dyn.2600.chat", Records: []string{
			"@ 300 IN A 198.51.100.10", "ipv4 IN A 198.51.100.10", "ipv6 IN AAAA 2001:db8::10",
			`@ IN CAA 0 issue "letsencrypt.org"`,
		}},
		DNS: DNSConfig{Listen: []string{"127.0.0.1:0"}, TSIGName: "he-xfer", TSIGSecret: testSecret,
			AllowTransfer: []string{"127.0.0.0/8"}},
		HTTP: HTTPConfig{TrustedProxies: []string{"127.0.0.1"}},
		IRC:  IRCConfig{Admins: []string{"*!*@staff.2600.net", "account:r0d3nt"}},
	}
	if err := c.finish(); err != nil {
		t.Fatal(err)
	}
	return c
}

func testStore(t *testing.T, c *Config) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(c.DataDir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestNames(t *testing.T) {
	good := map[string]string{"mybox": "mybox", "My-Box": "my-box", "abc.dyn.2600.chat": "abc", "a1b.dyn.2600.chat.": "a1b"}
	for in, want := range good {
		if got, ok := normalizeHost(in, "dyn.2600.chat."); !ok || got != want {
			t.Errorf("normalizeHost(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "ab", "-abc", "abc-", "a.b", "foo.example.com", "xn--abc", "a_b", "x y", strings.Repeat("a", 33), "foo.bar.dyn.2600.chat", "*", "a\nb"} {
		if got, ok := normalizeHost(in, "dyn.2600.chat."); ok {
			t.Errorf("normalizeHost(%q) accepted as %q", in, got)
		}
	}
	if !glob("*!*@staff.2600.net", "Nick!u@STAFF.2600.net") || glob("*!*@staff.2600.net", "n!u@evil.net") || !glob("a?c*", "abcdef") || glob("a?c", "ac") {
		t.Error("glob mismatch")
	}
}

func TestStore(t *testing.T) {
	c := testConfig(t)
	s := testStore(t, c)
	tok, err := s.Register("mybox", "nick", "", "u@h", "h:h", 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("mybox", "x", "", "u@h2", "h:h2", 2); err != ErrExists {
		t.Errorf("duplicate: %v", err)
	}
	s.Register("two", "nick", "", "u@h", "h:h", 2)
	if _, err := s.Register("three", "nick", "", "u@h", "h:h", 2); err != ErrLimit {
		t.Errorf("limit: %v", err)
	}
	s0, _ := s.Serial()
	v4 := "203.0.113.7"
	if ch, _, err := s.Update("mybox", tok, &v4, nil); err != nil || !ch {
		t.Fatalf("update: %v %v", ch, err)
	}
	s1, _ := s.Serial()
	if s1 <= s0 {
		t.Errorf("serial did not advance: %d -> %d", s0, s1)
	}
	if ch, _, _ := s.Update("mybox", tok, &v4, nil); ch {
		t.Error("same address reported as a change")
	}
	if s2, _ := s.Serial(); s2 != s1 {
		t.Error("serial moved on a no-op")
	}
	if _, _, err := s.Update("mybox", "wrong", &v4, nil); err != ErrAuth {
		t.Errorf("bad token: %v", err)
	}
	if _, _, err := s.Update("nosuch", tok, &v4, nil); err != ErrAuth {
		t.Errorf("unknown host: %v", err)
	}
	v6 := "2001:db8::7"
	_, h, _ := s.Update("mybox", tok, nil, &v6)
	if h.IPv4 != v4 || h.IPv6 != v6 {
		t.Errorf("v6 update clobbered v4: %+v", h)
	}
	nt, _ := s.Rotate("mybox")
	if s.CheckToken("mybox", tok) || !s.CheckToken("mybox", nt) {
		t.Error("rotate did not swap tokens")
	}
	st, _ := s.Stats(48)
	if st.Hosts != 2 || st.Live != 1 || st.WithV4 != 1 || st.WithV6 != 1 || st.Changes24h != 2 || st.Updates24h != 3 || len(st.Hours) != 48 {
		t.Errorf("stats: %+v", st)
	}
	if err := s.Block("mybox"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register("mybox", "x", "", "", "h:z", 0); err != ErrBlocked {
		t.Errorf("blocked: %v", err)
	}
	// "two" was never updated; it expires once the cutoff passes its creation.
	if n, _ := s.Expire(time.Now().Add(-time.Hour)); len(n) != 0 {
		t.Errorf("expired too early: %v", n)
	}
	if n, _ := s.Expire(time.Now().Add(time.Hour)); len(n) != 1 || n[0] != "two" {
		t.Errorf("expire: %v", n)
	}
}

func get(t *testing.T, h http.Handler, url, remote string, hdr map[string]string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", url, nil)
	r.RemoteAddr = remote
	for k, v := range hdr {
		if k == "auth" {
			u, p, _ := strings.Cut(v, ":")
			r.SetBasicAuth(u, p)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Body)
	return w.Code, strings.TrimSpace(string(b))
}

func TestHTTPUpdate(t *testing.T) {
	c := testConfig(t)
	s := testStore(t, c)
	d, _ := NewDNSServer(c, s)
	hs, err := NewHTTPServer(c, s, d)
	if err != nil {
		t.Fatal(err)
	}
	h := hs.Handler()
	tok, _ := s.Register("mybox", "n", "", "u@h", "h:h", 0)
	direct := "203.0.113.50:4000"

	cases := []struct {
		name, url, remote string
		hdr               map[string]string
		code              int
		body              string
	}{
		{"query auth", "/nic/update?hostname=mybox&password=" + tok, direct, nil, 200, "good 203.0.113.50"},
		{"repeat", "/nic/update?hostname=mybox.dyn.2600.chat&password=" + tok, direct, nil, 200, "nochg 203.0.113.50"},
		{"basic auth", "/nic/update", "203.0.113.51:1", map[string]string{"auth": "mybox:" + tok}, 200, "good 203.0.113.51"},
		{"explicit both", "/nic/update?hostname=mybox&myip=203.0.113.9,2001:db8:1::9&password=" + tok, direct, nil, 400, "badip"}, // 2001:db8::/32 is fine, see below
		{"bad token", "/nic/update?hostname=mybox&password=nope", direct, nil, 401, "badauth"},
		{"unknown host", "/nic/update?hostname=ghost&password=" + tok, direct, nil, 401, "badauth"},
		{"bad name", "/nic/update?hostname=a..b&password=" + tok, direct, nil, 400, "nohost"},
		{"other zone", "/nic/update?hostname=www.example.com&password=" + tok, direct, nil, 400, "nohost"},
		{"no host", "/nic/update", direct, nil, 400, "notfqdn"},
		{"private myip", "/nic/update?hostname=mybox&myip=192.168.1.1&password=" + tok, direct, nil, 400, "badip"},
		{"loopback myip", "/nic/update?hostname=mybox&myip=127.0.0.1&password=" + tok, direct, nil, 400, "badip"},
		{"cgnat myip", "/nic/update?hostname=mybox&myip=100.64.1.1&password=" + tok, direct, nil, 400, "badip"},
		{"junk myip", "/nic/update?hostname=mybox&myip=1.2.3&password=" + tok, direct, nil, 400, "badip"},
		{"spoofed XFF from untrusted peer", "/nic/update?hostname=mybox&password=" + tok, direct, map[string]string{"X-Forwarded-For": "198.51.100.99"}, 200, "good 203.0.113.50"},
		{"XFF via trusted proxy", "/nic/update?hostname=mybox&password=" + tok, "127.0.0.1:999", map[string]string{"X-Forwarded-For": "6.6.6.6, 198.51.100.77"}, 200, "good 198.51.100.77"},
		{"v6 via proxy keeps v4", "/nic/update?hostname=mybox&password=" + tok, "127.0.0.1:999", map[string]string{"X-Forwarded-For": "2a00:1450::5"}, 200, "good 2a00:1450::5"},
		{"offline", "/nic/update?hostname=mybox&offline=1&password=" + tok, direct, nil, 200, "good"},
	}
	// 2001:db8::/32 is documentation space but still global unicast to netip,
	// so the "explicit both" case is expected to succeed, not fail.
	cases[3].code, cases[3].body = 200, "good 203.0.113.9,2001:db8:1::9"
	for _, tc := range cases {
		code, body := get(t, h, tc.url, tc.remote, tc.hdr)
		if code != tc.code || body != tc.body {
			t.Errorf("%s: got %d %q, want %d %q", tc.name, code, body, tc.code, tc.body)
		}
		if tc.name == "v6 via proxy keeps v4" {
			if hh, _ := s.Get("mybox"); hh.IPv4 != "198.51.100.77" || hh.IPv6 != "2a00:1450::5" {
				t.Errorf("after v6 update: %+v", hh)
			}
		}
	}
	if hh, _ := s.Get("mybox"); hh.IPv4 != "" || hh.IPv6 != "" {
		t.Errorf("offline left addresses: %+v", hh)
	}

	// Ten bad tokens from one address locks that address out, others not.
	for i := 0; i < 12; i++ {
		get(t, h, "/nic/update?hostname=mybox&password=x", "203.0.113.200:1", nil)
	}
	if code, body := get(t, h, "/nic/update?hostname=mybox&password="+tok, "203.0.113.200:1", nil); code != 429 || body != "abuse" {
		t.Errorf("lockout: %d %q", code, body)
	}
	if code, _ := get(t, h, "/nic/update?hostname=mybox&password="+tok, "203.0.113.201:1", nil); code != 200 {
		t.Errorf("lockout hit an innocent address: %d", code)
	}

	if code, body := get(t, h, "/ip", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "198.51.100.3"}); code != 200 || body != "198.51.100.3" {
		t.Errorf("/ip: %d %q", code, body)
	}
	code, body := get(t, h, "/", direct, nil)
	if code != 200 || !strings.Contains(body, "you</span>.dyn.2600.chat") || !strings.Contains(body, "ipv4.dyn.2600.chat/nic/update") {
		t.Errorf("index: %d, %d bytes", code, len(body))
	}
	if strings.Contains(body, "mybox.dyn.2600.chat</td>") == false || strings.Contains(body, tok) {
		t.Error("index content wrong or leaks a token")
	}
	if !strings.Contains(body, `dyn2600 <span class="num">`+version+`</span>`) {
		t.Error("index footer does not show the version")
	}
	if code, body := get(t, h, "/api/stats", direct, nil); code != 200 || !strings.Contains(body, `"hosts_registered":1`) || !strings.Contains(body, `"version":"`+version+`"`) {
		t.Errorf("api: %d %s", code, body)
	}
}

func TestDNS(t *testing.T) {
	c := testConfig(t)
	s := testStore(t, c)

	// A fake secondary that records NOTIFYs.
	notified := make(chan string, 4)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	sec := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Opcode == dns.OpcodeNotify {
			// Never block: the bulk section below can trigger more NOTIFYs
			// than the buffer holds, and a stuck handler hangs Shutdown.
			select {
			case notified <- r.Question[0].Name:
			default:
			}
		}
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})}
	go sec.ActivateAndServe()
	defer sec.Shutdown()
	c.DNS.Notify = []string{pc.LocalAddr().String()}
	c.DNS.NotifyMinInterval = 1

	d, err := NewDNSServer(c, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown()
	stop := make(chan struct{})
	defer close(stop)
	go d.NotifyLoop(stop)
	addr := d.Addr()

	tok, _ := s.Register("mybox", "n", "", "u@h", "h:h", 0)
	s.Register("empty", "n", "", "u@h", "h:h", 0)
	v4, v6 := "203.0.113.7", "2001:db8::7"
	s.Update("mybox", tok, &v4, &v6)

	select {
	case z := <-notified:
		if z != "dyn.2600.chat." {
			t.Errorf("notify for %q", z)
		}
	case <-time.After(6 * time.Second):
		t.Error("no NOTIFY reached the secondary")
	}

	ask := func(name string, qtype uint16) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		r, _, err := new(dns.Client).Exchange(m, addr)
		if err != nil {
			t.Fatalf("query %s: %v", name, err)
		}
		return r
	}
	if r := ask("mybox.dyn.2600.chat.", dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != v4 || !r.Authoritative || r.Answer[0].Header().Ttl != 60 {
		t.Errorf("A: %v", r)
	}
	if r := ask("MyBox.dyn.2600.chat.", dns.TypeAAAA); len(r.Answer) != 1 {
		t.Errorf("AAAA (mixed case): %v", r)
	}
	if r := ask("mybox.dyn.2600.chat.", dns.TypeMX); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Errorf("NODATA: %v", r)
	}
	for _, n := range []string{"ghost.dyn.2600.chat.", "empty.dyn.2600.chat.", "a.mybox.dyn.2600.chat."} {
		if r := ask(n, dns.TypeA); r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 {
			t.Errorf("%s: want NXDOMAIN+SOA, got %v", n, r)
		}
	}
	if r := ask("dyn.2600.chat.", dns.TypeNS); len(r.Answer) != 5 {
		t.Errorf("NS: %v", r.Answer)
	}
	if r := ask("dyn.2600.chat.", dns.TypeSOA); len(r.Answer) != 1 || r.Answer[0].(*dns.SOA).Ns != "ns1.he.net." {
		t.Errorf("SOA: %v", r.Answer)
	}
	if r := ask("2600.chat.", dns.TypeA); r.Rcode != dns.RcodeRefused {
		t.Errorf("out of zone: %v", r.Rcode)
	}

	xfer := func(name, secret string) ([]dns.RR, error) {
		tr := new(dns.Transfer)
		m := new(dns.Msg)
		m.SetAxfr("dyn.2600.chat.")
		if name != "" {
			tr.TsigSecret = map[string]string{name: secret}
			m.SetTsig(name, dns.HmacSHA256, 300, time.Now().Unix())
		}
		ch, err := tr.In(m, addr)
		if err != nil {
			return nil, err
		}
		var out []dns.RR
		for e := range ch {
			if e.Error != nil {
				return nil, e.Error
			}
			out = append(out, e.RR...)
		}
		return out, nil
	}
	if rrs, err := xfer("", ""); err == nil {
		t.Errorf("unsigned AXFR succeeded with %d records", len(rrs))
	}
	if rrs, err := xfer("he-xfer.", "d3Jvbmd3cm9uZ3dyb25nd3Jvbmd3cm9uZ3dyb25nMTI="); err == nil {
		t.Errorf("AXFR with the wrong secret succeeded with %d records", len(rrs))
	}
	if rrs, err := xfer("other.", testSecret); err == nil {
		t.Errorf("AXFR with the wrong key name succeeded with %d records", len(rrs))
	}
	rrs, err := xfer("he-xfer.", testSecret)
	if err != nil {
		t.Fatalf("signed AXFR: %v", err)
	}
	// SOA + 5 NS + 4 static + A + AAAA + SOA
	if len(rrs) != 13 || rrs[0].Header().Rrtype != dns.TypeSOA || rrs[len(rrs)-1].Header().Rrtype != dns.TypeSOA {
		t.Errorf("AXFR returned %d records: %v", len(rrs), rrs)
	}
	if st := d.Status(); st.LastTransfer.IsZero() || st.LastTransferSerial != rrs[0].(*dns.SOA).Serial {
		t.Errorf("status after transfer: %+v", st)
	}

	// A restart must not forget the transfer: a new server on the same
	// database starts out knowing it.
	d2, err := NewDNSServer(c, s)
	if err != nil {
		t.Fatal(err)
	}
	if st := d2.Status(); st.LastTransfer.IsZero() || st.LastTransferSerial != rrs[0].(*dns.SOA).Serial {
		t.Errorf("status after restart: %+v", st)
	}

	// A big zone must still transfer (many envelopes).
	for i := 0; i < 2500; i++ {
		tk, err := s.Register(fmt.Sprintf("bulk%04d", i), "n", "", "", "", 0)
		if err != nil {
			t.Fatal(err)
		}
		ip := fmt.Sprintf("198.51.%d.%d", 100+i/250, i%250+1)
		s.Update(fmt.Sprintf("bulk%04d", i), tk, &ip, nil)
	}
	if rrs, err := xfer("he-xfer.", testSecret); err != nil || len(rrs) != 2513 {
		t.Errorf("large AXFR: %d records, %v", len(rrs), err)
	}

	// Outside allow_transfer, even a good key is refused.
	d.allow, _ = parsePrefixes([]string{"192.0.2.1"})
	if _, err := xfer("he-xfer.", testSecret); err == nil {
		t.Error("AXFR from a disallowed address succeeded")
	}
}

// fakeIRC is just enough server to drive the bot.
type fakeIRC struct {
	t       *testing.T
	conn    net.Conn
	r       *bufio.Reader
	account string // what WHOIS reports for anyone
}

func (f *fakeIRC) expect(prefix string) string {
	f.t.Helper()
	f.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		line, err := f.r.ReadString('\n')
		if err != nil {
			f.t.Fatalf("waiting for %q: %v", prefix, err)
		}
		line = stripFormat(strings.TrimRight(line, "\r\n"))
		if strings.HasPrefix(line, "WHOIS ") {
			nick := strings.TrimPrefix(line, "WHOIS ")
			if f.account != "" {
				fmt.Fprintf(f.conn, ":srv 330 dyn %s %s :is logged in as\r\n", nick, f.account)
			}
			fmt.Fprintf(f.conn, ":srv 318 dyn %s :End of /WHOIS list.\r\n", nick)
			continue
		}
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
}

func (f *fakeIRC) msg(from, text string) { fmt.Fprintf(f.conn, ":%s PRIVMSG dyn :%s\r\n", from, text) }

func TestBot(t *testing.T) {
	c := testConfig(t)
	s := testStore(t, c)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	c.IRC.Enabled, c.IRC.Server, c.IRC.Channels = true, l.Addr().String(), []string{"#2600"}
	c.Limits.MaxHostsPerUser = 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bot := NewBot(c, s, map[string]bool{"www": true, "wpm": true, "ipv4": true}, map[string]bool{"ipv4": true})
	bot.cmdLim = newLimiter(100, 100) // the test talks faster than a person
	go bot.Run(ctx)

	conn, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	f := &fakeIRC{t: t, conn: conn, r: bufio.NewReader(conn)}
	f.expect("NICK dyn")
	f.expect("USER dyn")
	fmt.Fprint(conn, ":srv 001 dyn :Welcome\r\nPING :abc\r\n")
	f.expect("JOIN #2600")
	f.expect("PONG :abc")

	alice := "alice!al@home.example"
	f.msg(alice, "register www")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "reserved") {
		t.Errorf("reserved: %s", l)
	}
	f.msg(alice, "register a")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "not a usable name") {
		t.Errorf("bad name: %s", l)
	}
	f.msg(alice, "REGISTER MyBox")
	line := f.expect("NOTICE alice :✔ mybox.dyn.2600.chat is yours. Token: ")
	tok := line[strings.LastIndex(line, " ")+1:]
	if !s.CheckToken("mybox", tok) {
		t.Fatalf("token from the bot does not work: %q", tok)
	}
	f.expect("NOTICE alice :⏳ Names that get no update")
	if h, _ := s.Get("mybox"); h.OwnerNick != "alice" || h.OwnerMask != "al@home.example" || h.OwnerKey != "h:home.example" {
		t.Errorf("owner: %+v", h)
	}

	// Someone else, same visible host (shared shell): cannot take or manage it.
	bob := "bob!bob@home.example"
	f.msg(bob, "register mybox")
	if l := f.expect("NOTICE bob"); !strings.Contains(l, "not available") {
		t.Errorf("duplicate: %s", l)
	}
	f.msg(bob, "delete mybox")
	if l := f.expect("NOTICE bob"); !strings.Contains(l, "not yours") {
		t.Errorf("delete without token: %s", l)
	}
	f.msg(bob, "list")
	if l := f.expect("NOTICE bob"); !strings.Contains(l, "No hostnames") {
		t.Errorf("bob lists alice's host: %s", l)
	}
	f.msg(bob, "token mybox wrongtoken")
	if l := f.expect("NOTICE bob"); !strings.Contains(l, "not yours") {
		t.Errorf("rotate with bad token: %s", l)
	}
	if _, err := s.Get("mybox"); err != nil || !s.CheckToken("mybox", tok) {
		t.Fatal("bob changed alice's host")
	}
	// The shared host counts toward one limit of 2.
	f.msg(bob, "register bobbox")
	f.expect("NOTICE bob :✔ bobbox.dyn.2600.chat is yours")
	f.expect("NOTICE bob :⏳ Names that get no update")
	f.msg(bob, "register third")
	if l := f.expect("NOTICE bob"); !strings.Contains(l, "limit") {
		t.Errorf("limit: %s", l)
	}

	f.msg(alice, "list")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "mybox.dyn.2600.chat") || strings.Contains(l, "bobbox") {
		t.Errorf("list: %s", l)
	}
	f.msg(alice, "token mybox "+tok)
	line = f.expect("NOTICE alice :🔑 New token for mybox.dyn.2600.chat: ")
	tok2 := strings.Fields(strings.SplitN(line, ": ", 2)[1])[0]
	if s.CheckToken("mybox", tok) || !s.CheckToken("mybox", tok2) {
		t.Error("token rotation through the bot failed")
	}

	// Line injection: a CR in a message must not become a second command.
	f.msg(alice, "register x\rQUIT :pwned")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "not a usable name") && !strings.Contains(l, "Unknown") && !strings.Contains(l, "is yours") {
		t.Errorf("injection: %s", l)
	}

	// Admin by hostmask; non-admins get nothing from admin commands.
	f.msg(alice, "block bobbox")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "Unknown command") {
		t.Errorf("non-admin block: %s", l)
	}
	f.msg("oper!o@staff.2600.net", "owner mybox")
	if l := f.expect("NOTICE oper"); !strings.Contains(l, "al@home.example") {
		t.Errorf("owner: %s", l)
	}
	// An admin may claim a built-in reserved name, but not one the zone uses.
	f.msg(alice, "register wpm")
	if l := f.expect("NOTICE alice"); !strings.Contains(l, "reserved") {
		t.Errorf("reserved name, non-admin: %s", l)
	}
	f.msg("oper!o@staff.2600.net", "register ipv4")
	if l := f.expect("NOTICE oper"); !strings.Contains(l, "reserved") {
		t.Errorf("zone's own name, admin: %s", l)
	}
	f.msg("oper!o@staff.2600.net", "register wpm")
	f.expect("NOTICE oper :✔ wpm.dyn.2600.chat is yours. Token: ")
	f.expect("NOTICE oper :⏳ Names that get no update")
	if h, _ := s.Get("wpm"); h.OwnerNick != "oper" {
		t.Errorf("reserved name, admin: %+v", h)
	}
	if _, err := s.Get("ipv4"); err != ErrNotFound {
		t.Error("an admin registered a name the zone uses")
	}
	f.msg("oper!o@staff.2600.net", "block bobbox")
	f.expect("NOTICE oper :bobbox.dyn.2600.chat removed and blocked")
	if _, err := s.Get("bobbox"); err != ErrNotFound {
		t.Error("block left the host")
	}

	// Services account: ownership follows the account, not the host.
	f.account = "carol"
	f.msg("carol!c@one.example", "register carolbox")
	f.expect("NOTICE carol :✔ carolbox.dyn.2600.chat is yours")
	f.expect("NOTICE carol :⏳ Names that get no update")
	f.msg("carol!c@two.example", "delete carolbox")
	f.expect("NOTICE carol :✔ carolbox.dyn.2600.chat is deleted.")

	// CTCP: VERSION is answered, anything else is ignored.
	fmt.Fprintf(conn, ":%s PRIVMSG dyn :\x01PING 123\x01\r\n", alice)
	fmt.Fprintf(conn, ":%s PRIVMSG dyn :\x01VERSION\x01\r\n", alice)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if l, _ := f.r.ReadString('\n'); !strings.HasPrefix(l, "NOTICE alice :\x01VERSION dyn2600 "+version+" (built-in IRC client, go") ||
		!strings.HasSuffix(l, " https://dyn.2600.chat\x01\r\n") {
		t.Errorf("CTCP VERSION: %q", l)
	}
	// Channel trigger.
	fmt.Fprintf(conn, ":%s PRIVMSG #2600 :!dyn\r\n", alice)
	if l := f.expect("PRIVMSG #2600"); !strings.Contains(l, "/msg dyn help") {
		t.Errorf("channel trigger: %s", l)
	}
}

// socialBot is a bot with no connection: the test feeds it server lines and
// clock ticks, and reads what it would have sent.
type socialBot struct {
	*Bot
	t   *testing.T
	s   *Store
	now time.Time
}

func newSocialBot(t *testing.T, tweak func(*Config)) *socialBot {
	t.Helper()
	c := testConfig(t)
	c.IRC.Channels = []string{"#2600"}
	c.IRC.Social.Enabled = true
	if tweak != nil {
		tweak(c)
	}
	if err := c.finish(); err != nil {
		t.Fatal(err)
	}
	sb := &socialBot{t: t, s: testStore(t, c), now: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)}
	sb.Bot = NewBot(c, sb.s, map[string]bool{"www": true}, nil)
	sb.s.now = func() time.Time { return sb.now }
	sb.clock = func() time.Time { return sb.now }
	sb.nick, sb.out, sb.pending = "dyn", make(chan string, 64), map[string]*whois{}
	sb.in(":srv 005 dyn TOPICLEN=120 :are supported", ":dyn!dyn@bot JOIN #2600")
	return sb
}

func (sb *socialBot) in(lines ...string) {
	sb.t.Helper()
	for _, l := range lines {
		if err := sb.handle(parseIRC(l)); err != nil {
			sb.t.Fatal(err)
		}
	}
}

// pass moves the clock forward d, ticking once a second like the session.
func (sb *socialBot) pass(d time.Duration) {
	for end := sb.now.Add(d); sb.now.Before(end); {
		sb.now = sb.now.Add(time.Second)
		sb.socialTick(sb.now)
	}
}

// sent drains what the bot wrote, colours intact.
func (sb *socialBot) sent() []string {
	var out []string
	for {
		select {
		case l := <-sb.out:
			out = append(out, l)
		default:
			return out
		}
	}
}

func (sb *socialBot) chatter(n int) {
	for i := 0; i < n; i++ {
		sb.in(":alice!al@home.example PRIVMSG #2600 :so anyway")
	}
}

func TestFormat(t *testing.T) {
	for in, want := range map[string]string{
		"plain ▸ text":                    "plain ▸ text",
		"\x02bold\x02 \x0310teal\x0f":     "bold teal",
		"\x034,12both\x03 1\x0f":          "both 1",
		"\x0304,5 five \x1funder\x1f\x16": " five under",
		"\x03,not a colour":               ",not a colour",
	} {
		if got := stripFormat(in); got != want {
			t.Errorf("stripFormat(%q) = %q, want %q", in, got, want)
		}
	}
	if got := truncate("ab▸cd", 4); got != "ab" {
		t.Errorf("truncate split a character: %q", got)
	}
	if got := spark([]int64{0, 1, 5, 10}); got != "▁▂▅█" {
		t.Errorf("spark: %q", got)
	}
	for _, c := range []struct{ prev, cur, want int64 }{{9, 10, 10}, {10, 11, 0}, {24, 51, 50}, {999, 1000, 1000}, {1499, 1502, 1500}, {1502, 1503, 0}} {
		if got := milestone(c.prev, c.cur); got != c.want {
			t.Errorf("milestone(%d, %d) = %d, want %d", c.prev, c.cur, got, c.want)
		}
	}
	for _, c := range [][3]string{
		{"", "x", "[🌐 x]"},
		{"Welcome to #2600 | be nice", "x", "Welcome to #2600 | be nice [🌐 x]"},
		{"a [🌐 old ▸ 3 live] | b", "new", "a [🌐 new] | b"},
		{"a [🌐 cut off", "new", "a [🌐 new]"},
	} {
		if got := mergeTopic(c[0], c[1]); got != c[2] {
			t.Errorf("mergeTopic(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestGreet(t *testing.T) {
	sb := newSocialBot(t, func(c *Config) {
		no := false
		c.IRC.Social.GreetIgnore, c.IRC.Social.Topic = []string{"*!*@bots.example"}, &no
	})
	sb.in(":srv 353 dyn = #2600 :dyn @oldtimer +Regular", ":srv 366 dyn #2600 :End of /NAMES list.")
	sb.sent()

	// A newcomer is welcomed once, after a short pause, by name and in colour.
	sb.in(":newbie!n@home.example JOIN #2600")
	if got := sb.sent(); len(got) != 0 {
		t.Fatalf("greeted before the join settled: %q", got)
	}
	sb.pass(greetDelay)
	got := sb.sent()
	if len(got) != 1 || !strings.HasPrefix(got[0], "PRIVMSG #2600 :👋 Welcome to #2600, \x02newbie\x0f!") ||
		!strings.Contains(stripFormat(got[0]), "newbie.dyn.2600.chat ▸ /msg dyn help") {
		t.Fatalf("greeting: %q", got)
	}
	sb.in(":newbie!n@home.example PART #2600", ":newbie!n@home.example JOIN #2600")
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("greeted twice: %q", got)
	}

	// Not greeted: people who were here first, ignored masks, people who
	// left again, and a nick that is no use as a hostname gets "yourname".
	sb.in(":Regular!r@home.example PART #2600", ":regular!r@home.example JOIN #2600",
		":helper!h@bots.example JOIN #2600", ":flyby!f@home.example JOIN #2600", ":flyby!f@home.example QUIT :bye")
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("should have stayed quiet: %q", got)
	}
	sb.in(":[x]!x@home.example JOIN #2600")
	sb.pass(greetDelay)
	if got := sb.sent(); len(got) != 1 || !strings.Contains(stripFormat(got[0]), "Hey [x],") || !strings.Contains(got[0], "yourname.dyn.2600.chat") {
		t.Errorf("odd nick: %q", got)
	}

	// A netsplit healing brings a crowd back at once: nobody is greeted
	// then, and they still get their welcome on a quieter day.
	sb.pass(time.Minute)
	for _, n := range []string{"s1", "s2", "s3", "s4", "s5"} {
		sb.in(":" + n + "!u@split.example JOIN #2600")
	}
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("greeted a netsplit: %q", got)
	}
	sb.in(":s1!u@split.example QUIT :bye", ":s1!u@split.example JOIN #2600")
	sb.pass(greetDelay)
	if got := sb.sent(); len(got) != 1 || !strings.Contains(got[0], "s1") {
		t.Errorf("after the split: %q", got)
	}

	// Colours off: the same line, symbols only. A +c channel is noticed.
	sb.in(":srv 408 dyn #2600 :You cannot use control codes on this channel. Not sent: hi")
	sb.pass(time.Minute)
	sb.in(":later!l@home.example JOIN #2600")
	sb.pass(greetDelay)
	if got := sb.sent(); len(got) != 1 || got[0] != stripFormat(got[0]) || !strings.Contains(got[0], "▸") {
		t.Errorf("plain channel: %q", got)
	}
}

func TestChannelLife(t *testing.T) {
	sb := newSocialBot(t, func(c *Config) { c.IRC.Social.DigestAt = "17:00" })
	sb.in(":srv 332 dyn #2600 :Welcome to #2600 | be nice", ":srv 366 dyn #2600 :End of /NAMES list.")
	for i := 0; i < 6; i++ {
		tok, err := sb.s.Register(fmt.Sprintf("box%d", i), "n", "", "u@h", fmt.Sprintf("k%d", i), 0)
		if err != nil {
			t.Fatal(err)
		}
		v4 := fmt.Sprintf("203.0.113.%d", i+1)
		if _, _, err := sb.s.Update(fmt.Sprintf("box%d", i), tok, &v4, nil); err != nil {
			t.Fatal(err)
		}
	}

	// Topic: our segment is added to what is there, once.
	sb.pass(slowTickEvery)
	want := "TOPIC #2600 :Welcome to #2600 | be nice [🌐 dyn.2600.chat ▸ 6 live ▸ /msg dyn help]"
	if got := sb.sent(); len(got) != 1 || got[0] != want {
		t.Fatalf("topic: %q", got)
	}
	sb.in(":dyn!dyn@bot " + want)

	// Adverts: none into a silent room, none before the interval, then one,
	// and the next is a different line.
	sb.pass(9 * time.Hour) // crosses 17:00 UTC: the digest, which also defers the advert
	got := sb.sent()
	if len(got) != 1 || !strings.Contains(stripFormat(got[0]), "📊 dyn.2600.chat last 24 h ▸ 6 hostnames live ▸ 6 address changes ▸ 6 check-ins") ||
		!strings.Contains(got[0], "▁█") || !strings.Contains(stripFormat(got[0]), "▸ 6 new") {
		t.Fatalf("digest: %q", got)
	}
	sb.chatter(30)
	sb.pass(time.Hour)
	if got := sb.sent(); len(got) != 0 {
		t.Fatalf("advert too soon after the digest: %q", got)
	}
	sb.pass(8 * time.Hour)
	first := sb.sent()
	if len(first) != 1 || !strings.Contains(first[0], "/msg dyn help") {
		t.Fatalf("advert: %q", first)
	}
	sb.pass(9 * time.Hour)
	if got := sb.sent(); len(got) != 0 {
		t.Fatalf("advert with nobody talking: %q", got)
	}
	sb.chatter(30)
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 1 || got[0] == first[0] {
		t.Fatalf("second advert: %q (first %q)", got, first)
	}

	// New registrations: a count, never the name; a batch is one line; a
	// milestone says so.
	sb.s.Register("secretbox", "n", "", "u@h", "kx", 0)
	sb.pass(slowTickEvery)
	got = sb.sent()
	if len(got) != 1 || !strings.Contains(stripFormat(got[0]), "✨ A new hostname was just claimed on dyn.2600.chat ▸ 7 registered") || strings.Contains(got[0], "secretbox") {
		t.Fatalf("announce: %q", got)
	}
	for _, n := range []string{"m1", "m2", "m3"} {
		sb.s.Register(n, "n", "", "u@h", "k"+n, 0)
		sb.pass(slowTickEvery)
	}
	if got := sb.sent(); len(got) != 0 {
		t.Fatalf("announced again inside the gap: %q", got)
	}
	sb.pass(announceGap)
	if got := sb.sent(); len(got) != 1 || !strings.Contains(stripFormat(got[0]), "🎉 dyn.2600.chat just passed 10 hostnames") {
		t.Fatalf("milestone: %q", got)
	}

	// The topic follows the count, but no more often than topic_hours.
	tok, _ := sb.s.Rotate("secretbox")
	v4 := "203.0.113.77"
	if _, _, err := sb.s.Update("secretbox", tok, &v4, nil); err != nil {
		t.Fatal(err)
	}
	sb.pass(time.Minute)
	got = sb.sent()
	if len(got) != 1 || got[0] != "TOPIC #2600 :Welcome to #2600 | be nice [🌐 dyn.2600.chat ▸ 7 live ▸ /msg dyn help]" {
		t.Fatalf("topic refresh: %q", got)
	}
	sb.in(":dyn!dyn@bot " + got[0])
	if err := sb.s.Delete("secretbox"); err != nil {
		t.Fatal(err)
	}
	sb.pass(time.Hour)
	if got := sb.sent(); len(got) != 0 {
		t.Fatalf("topic changed again too soon: %q", got)
	}

	// "!dyn stats" answers in the channel; "!dyn" still points the way.
	sb.in(":alice!al@home.example PRIVMSG #2600 :!dyn stats", ":alice!al@home.example PRIVMSG #2600 :!DYN")
	got = sb.sent()
	if len(got) != 2 || !strings.Contains(got[0], "📊") || !strings.Contains(stripFormat(got[1]), "🌐 alice: free hostnames under dyn.2600.chat ▸ /msg dyn help ▸ https://dyn.2600.chat") {
		t.Fatalf("triggers: %q", got)
	}
	sb.in(":alice!al@home.example PRIVMSG #2600 :!dyn")
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("trigger is not rate limited: %q", got)
	}

	// An operator who removes our segment is obeyed.
	sb.in(":oper!o@staff.2600.net TOPIC #2600 :Welcome to #2600")
	sb.pass(13 * time.Hour)
	for _, l := range sb.sent() {
		if strings.HasPrefix(l, "TOPIC ") {
			t.Errorf("put the segment back after it was removed: %q", l)
		}
	}
}

func TestTopicLimits(t *testing.T) {
	sb := newSocialBot(t, nil)
	sb.in(":srv 332 dyn #2600 :"+strings.Repeat("x", 100), ":srv 366 dyn #2600 :End")
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("topic over TOPICLEN: %q", got)
	}

	// No topic at all, and no ops: one try, then quiet.
	sb = newSocialBot(t, nil)
	sb.in(":srv 366 dyn #2600 :End")
	sb.pass(time.Minute)
	if got := sb.sent(); len(got) != 1 || got[0] != "TOPIC #2600 :[🌐 dyn.2600.chat ▸ 0 live ▸ /msg dyn help]" {
		t.Fatalf("empty topic: %q", got)
	}
	sb.in(":srv 482 dyn #2600 :You're not channel operator")
	sb.pass(25 * time.Hour)
	for _, l := range sb.sent() {
		if strings.HasPrefix(l, "TOPIC ") {
			t.Errorf("kept trying without ops: %q", l)
		}
	}

	// Everything off by default.
	sb = newSocialBot(t, func(c *Config) { c.IRC.Social.Enabled = false })
	sb.in(":srv 366 dyn #2600 :End", ":newbie!n@home.example JOIN #2600")
	sb.chatter(40)
	sb.pass(30 * time.Hour)
	if got := sb.sent(); len(got) != 0 {
		t.Errorf("social features ran while disabled: %q", got)
	}
}

// The shipped example must keep loading, social section included.
func TestExampleConfig(t *testing.T) {
	c := &Config{}
	md, err := toml.DecodeFile("config.example.toml", c)
	if err != nil {
		t.Fatal(err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		t.Errorf("keys the program does not know: %v", u)
	}
	c.DNS.TSIGSecret = testSecret
	if err := c.finish(); err != nil {
		t.Fatal(err)
	}
	if s := c.IRC.Social; s.Enabled || !*s.Greet || s.AdvertHours != 8 || s.digestMin != 17*60 || !*c.IRC.Colors {
		t.Errorf("social defaults: %+v", s)
	}
}

func TestRequireAccount(t *testing.T) {
	sb := newSocialBot(t, func(c *Config) { c.IRC.RequireAccount = true })
	ask := func(from, nick, name string, whois ...string) string {
		t.Helper()
		sb.sent()
		sb.in(":" + from + " PRIVMSG dyn :register " + name)
		sb.in(whois...)
		sb.in(":srv 318 dyn " + nick + " :End of /WHOIS list.")
		for _, l := range sb.sent() {
			if strings.HasPrefix(l, "NOTICE "+nick+" :") {
				return stripFormat(l)
			}
		}
		t.Fatalf("no answer for %s", nick)
		return ""
	}
	if l := ask("anon!a@home.example", "anon", "anonbox"); !strings.Contains(l, "identify with NickServ") {
		t.Errorf("unidentified user: %s", l)
	}
	if _, err := sb.s.Get("anonbox"); err != ErrNotFound {
		t.Error("unidentified user got a hostname")
	}
	if l := ask("carol!c@home.example", "carol", "carolbox", ":srv 330 dyn carol carol :is logged in as"); !strings.Contains(l, "carolbox.dyn.2600.chat is yours") {
		t.Errorf("logged-in user: %s", l)
	}
	if l := ask("dave!d@home.example", "dave", "davebox", ":srv 307 dyn dave :has identified for this nick"); !strings.Contains(l, "davebox.dyn.2600.chat is yours") {
		t.Errorf("identified nick: %s", l)
	}
	if l := ask("oper!o@staff.2600.net", "oper", "operbox"); !strings.Contains(l, "operbox.dyn.2600.chat is yours") {
		t.Errorf("admin: %s", l)
	}
	// Everything but register still works without an account.
	sb.sent()
	sb.in(":anon!a@home.example PRIVMSG dyn :help", ":srv 318 dyn anon :End")
	if got := sb.sent(); len(got) < 5 {
		t.Errorf("help for an unidentified user: %q", got)
	}

	// Off by default: anyone may register.
	sb = newSocialBot(t, nil)
	if l := ask("anon!a@home.example", "anon", "anonbox"); !strings.Contains(l, "anonbox.dyn.2600.chat is yours") {
		t.Errorf("switch off: %s", l)
	}
}
