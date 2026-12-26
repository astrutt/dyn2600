package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var webFS embed.FS

type HTTPServer struct {
	cfg     *Config
	store   *Store
	dns     *DNSServer // may be nil in tests
	trusted []netip.Prefix
	tmpl    *template.Template

	hostLim *limiter // updates per hostname
	failLim *limiter // failed auth per client IP

	mu       sync.Mutex
	cached   *pageData
	cachedAt time.Time
}

func NewHTTPServer(cfg *Config, store *Store, d *DNSServer) (*HTTPServer, error) {
	h := &HTTPServer{cfg: cfg, store: store, dns: d,
		hostLim: newLimiter(1.0/30, 10), // 10 in a burst, then one per 30 s
		failLim: newLimiter(1.0/60, 10), // 10 bad tokens, then one per minute
	}
	h.trusted, _ = parsePrefixes(cfg.HTTP.TrustedProxies)
	t, err := template.New("index.html").Funcs(template.FuncMap{"ago": ago}).ParseFS(webFS, "web/index.html")
	if err != nil {
		return nil, err
	}
	h.tmpl = t
	return h, nil
}

func (h *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/nic/update", h.update)
	mux.HandleFunc("/update", h.update)
	mux.HandleFunc("/ip", h.ip)
	mux.HandleFunc("/api/stats", h.apiStats)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("/", h.index)
	return mux
}

// clientIP is the peer address, unless the peer is a trusted proxy, in
// which case it is taken from the configured header.
func (h *HTTPServer) clientIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	peer = peer.Unmap().WithZone("")
	if !inPrefixes(h.trusted, peer) {
		return peer, true
	}
	hdr := h.cfg.HTTP.ClientIPHeader
	if !strings.EqualFold(hdr, "X-Forwarded-For") {
		a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(hdr)))
		if err != nil {
			return peer, true
		}
		return a.Unmap(), true
	}
	// Rightmost entry that is not itself one of our proxies.
	parts := strings.Split(strings.Join(r.Header.Values(hdr), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if a = a.Unmap(); !inPrefixes(h.trusted, a) {
			return a, true
		}
	}
	return peer, true
}

// limKey groups IPv6 clients by /64 so one subscriber is one key.
func limKey(a netip.Addr) string {
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicAddr reports whether a may be published: a real, routable address.
func (h *HTTPServer) publicAddr(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if h.cfg.HTTP.AllowPrivate {
		return true
	}
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !cgnat.Contains(a)
}

func plain(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintln(w, body)
}

// update implements the dyndns2 protocol as used by ddclient, inadyn,
// routers and Hurricane Electric's own endpoint:
//
//	GET /nic/update?hostname=NAME&password=TOKEN[&myip=ADDR[,ADDR]]
//	or HTTP Basic auth with user=NAME, password=TOKEN.
func (h *HTTPServer) update(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		plain(w, http.StatusMethodNotAllowed, "badagent")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		plain(w, http.StatusBadRequest, "badagent")
		return
	}
	client, ok := h.clientIP(r)
	if !ok {
		plain(w, http.StatusBadRequest, "badagent")
		return
	}
	if h.failLim.empty(limKey(client)) {
		plain(w, http.StatusTooManyRequests, "abuse")
		return
	}
	user, pass, _ := r.BasicAuth()
	hostname := r.Form.Get("hostname")
	if hostname == "" {
		hostname = user
	}
	if p := r.Form.Get("password"); p != "" {
		pass = p
	}
	if hostname == "" {
		plain(w, http.StatusBadRequest, "notfqdn")
		return
	}
	if strings.Contains(hostname, ",") {
		plain(w, http.StatusBadRequest, "numhost")
		return
	}
	label, ok := normalizeHost(hostname, h.cfg.Zone.Name)
	if !ok {
		plain(w, http.StatusBadRequest, "nohost")
		return
	}
	if pass == "" {
		w.Header().Set("WWW-Authenticate", `Basic realm="dyn"`)
		plain(w, http.StatusUnauthorized, "badauth")
		return
	}

	// Which addresses to set. Explicit myip/myipv6 wins; otherwise the
	// address the request came from, which sets only that family.
	var v4, v6 *string
	if off := r.Form.Get("offline"); off != "" && off != "0" && !strings.EqualFold(off, "no") {
		empty := ""
		v4, v6 = &empty, &empty
	} else {
		raw := strings.Join(append(r.Form["myip"], r.Form["myipv6"]...), ",")
		var addrs []netip.Addr
		for _, f := range strings.Split(raw, ",") {
			if f = strings.TrimSpace(f); f == "" {
				continue
			}
			a, err := netip.ParseAddr(f)
			if err != nil {
				plain(w, http.StatusBadRequest, "badip")
				return
			}
			addrs = append(addrs, a.Unmap().WithZone(""))
		}
		if len(addrs) == 0 {
			addrs = []netip.Addr{client}
		}
		for _, a := range addrs {
			if !h.publicAddr(a) {
				plain(w, http.StatusBadRequest, "badip")
				return
			}
			s := a.String()
			if a.Is4() {
				v4 = &s
			} else {
				v6 = &s
			}
		}
	}

	if !h.store.CheckToken(label, pass) {
		h.failLim.take(limKey(client))
		plain(w, http.StatusUnauthorized, "badauth")
		return
	}
	if !h.hostLim.take(label) {
		plain(w, http.StatusTooManyRequests, "abuse")
		return
	}
	changed, host, err := h.store.Update(label, pass, v4, v6)
	switch {
	case err == ErrAuth:
		plain(w, http.StatusUnauthorized, "badauth")
		return
	case err != nil:
		log.Printf("http: update %s: %v", label, err)
		plain(w, http.StatusInternalServerError, "911")
		return
	}
	var set []string
	if v4 != nil && host.IPv4 != "" {
		set = append(set, host.IPv4)
	}
	if v6 != nil && host.IPv6 != "" {
		set = append(set, host.IPv6)
	}
	verb := "nochg"
	if changed {
		verb = "good"
		log.Printf("http: %s -> %s (from %s)", label, strings.Join(set, ","), client)
	}
	plain(w, http.StatusOK, strings.TrimSpace(verb+" "+strings.Join(set, ",")))
}

func (h *HTTPServer) ip(w http.ResponseWriter, r *http.Request) {
	if a, ok := h.clientIP(r); ok {
		plain(w, http.StatusOK, a.String())
		return
	}
	plain(w, http.StatusBadRequest, "unknown")
}

// ---- status page ------------------------------------------------------------

type bar struct {
	X, Y, H float64
	Title   string
}

type pageData struct {
	Zone, URL, Host      string
	Version              string
	Nick, Network        string
	IRC                  bool
	TTL                  uint32
	MaxHosts, Expire     int
	S                    Stats
	Sync                 SyncStatus
	InSync               bool
	Bars                 []bar
	BarW                 float64
	PeakChanges          int64
	Generated            time.Time
	HasV4Name, HasV6Name bool
}

func (h *HTTPServer) page() (*pageData, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cached != nil && time.Since(h.cachedAt) < 15*time.Second {
		return h.cached, nil
	}
	st, err := h.store.Stats(48)
	if err != nil {
		return nil, err
	}
	zone := strings.TrimSuffix(h.cfg.Zone.Name, ".")
	p := &pageData{
		Zone: zone, URL: h.cfg.HTTP.PublicURL, Host: strings.TrimPrefix(strings.TrimPrefix(h.cfg.HTTP.PublicURL, "https://"), "http://"),
		Nick: h.cfg.IRC.Nick, Network: h.cfg.IRC.Network, IRC: h.cfg.IRC.Enabled,
		TTL: h.cfg.Zone.TTL, MaxHosts: h.cfg.Limits.MaxHostsPerUser, Expire: h.cfg.Limits.ExpireDays,
		S: st, Generated: time.Now(), Version: version,
	}
	if h.dns != nil {
		p.Sync = h.dns.Status()
		p.InSync = p.Sync.LastTransferSerial == st.Serial
		_, p.HasV4Name = h.dns.static["ipv4."+h.cfg.Zone.Name]
		_, p.HasV6Name = h.dns.static["ipv6."+h.cfg.Zone.Name]
	}
	// 48 hourly bars in a 480x80 box.
	for _, hr := range st.Hours {
		if hr.Changes > p.PeakChanges {
			p.PeakChanges = hr.Changes
		}
	}
	p.BarW = 480.0/float64(len(st.Hours)) - 2
	for i, hr := range st.Hours {
		ht := 1.0
		if p.PeakChanges > 0 && hr.Changes > 0 {
			ht = 4 + 72*float64(hr.Changes)/float64(p.PeakChanges)
		}
		p.Bars = append(p.Bars, bar{
			X: float64(i) * 480.0 / float64(len(st.Hours)), Y: 80 - ht, H: ht,
			Title: fmt.Sprintf("%s UTC: %d changes, %d check-ins", time.Unix(hr.Hour, 0).UTC().Format("Jan 2 15:04"), hr.Changes, hr.Updates),
		})
	}
	h.cached, h.cachedAt = p, time.Now()
	return p, nil
}

func (h *HTTPServer) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	p, err := h.page()
	if err != nil {
		log.Printf("http: stats: %v", err)
		http.Error(w, "stats unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=15")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if err := h.tmpl.Execute(w, p); err != nil {
		log.Printf("http: render: %v", err)
	}
}

func (h *HTTPServer) apiStats(w http.ResponseWriter, r *http.Request) {
	p, err := h.page()
	if err != nil {
		http.Error(w, "stats unavailable", http.StatusInternalServerError)
		return
	}
	out := map[string]any{
		"zone": p.Zone, "version": version, "serial": p.S.Serial,
		"hosts_registered": p.S.Hosts, "hosts_live": p.S.Live, "hosts_ipv4": p.S.WithV4, "hosts_ipv6": p.S.WithV6,
		"hosts_active_24h": p.S.Active24h, "checkins_24h": p.S.Updates24h, "changes_24h": p.S.Changes24h,
		"registrations_24h": p.S.Reg24h, "last_change": p.S.LastChange,
		"secondaries_in_sync": p.InSync, "last_transfer": unixOrZero(p.Sync.LastTransfer),
		"hours": p.S.Hours,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=15")
	_ = json.NewEncoder(w).Encode(out)
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// ago renders a unix time or time.Time as "3 min ago".
func ago(v any) string {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case int64:
		if x > 0 {
			t = time.Unix(x, 0)
		}
	}
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t)
	switch {
	case d < 90*time.Second:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < 90*time.Minute:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

// ---- token-bucket limiter ---------------------------------------------------

type bucket struct {
	tokens float64
	at     time.Time
}

type limiter struct {
	mu    sync.Mutex
	rate  float64 // tokens per second
	burst float64
	m     map[string]*bucket
}

func newLimiter(rate, burst float64) *limiter {
	return &limiter{rate: rate, burst: burst, m: map[string]*bucket{}}
}

func (l *limiter) refill(key string, create bool) *bucket {
	now := time.Now()
	b := l.m[key]
	if b == nil {
		if !create {
			return nil
		}
		if len(l.m) > 50000 { // crude bound: drop everything that has recovered
			for k, v := range l.m {
				if v.tokens+now.Sub(v.at).Seconds()*l.rate >= l.burst {
					delete(l.m, k)
				}
			}
		}
		b = &bucket{tokens: l.burst, at: now}
		l.m[key] = b
		return b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.at).Seconds()*l.rate)
	b.at = now
	return b
}

// take spends one token; false means the key is over its limit.
func (l *limiter) take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.refill(key, true)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// empty reports whether the key has no tokens left, without spending one.
func (l *limiter) empty(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.refill(key, false)
	return b != nil && b.tokens < 1
}
