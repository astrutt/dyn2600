package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// DNSServer is the hidden primary. It is authoritative for one zone, hands
// it to the secondaries by AXFR, and tells them when the serial moves.
// It is not meant to face resolvers: firewall port 53 to the secondaries.
type DNSServer struct {
	cfg    *Config
	store  *Store
	zone   string              // fqdn, lower case
	static map[string][]dns.RR // owner name -> records from config (+ NS)
	allow  []netip.Prefix
	srvs   []*dns.Server

	mu           sync.Mutex
	lastXfer     time.Time
	lastXferPeer string
	lastXferSer  uint32
	lastNotify   time.Time
	notifyOK     bool
	notifiedSer  uint32
}

func NewDNSServer(cfg *Config, store *Store) (*DNSServer, error) {
	d := &DNSServer{cfg: cfg, store: store, zone: cfg.Zone.Name, static: map[string][]dns.RR{}}
	d.allow, _ = parsePrefixes(cfg.DNS.AllowTransfer)
	d.lastXferSer, d.lastXfer = store.LastTransfer()
	for _, ns := range cfg.Zone.Nameservers {
		d.addStatic(&dns.NS{
			Hdr: dns.RR_Header{Name: d.zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400},
			Ns:  dns.Fqdn(strings.ToLower(ns)),
		})
	}
	for _, line := range cfg.Zone.Records {
		rr, err := dns.NewRR("$ORIGIN " + d.zone + "\n$TTL 300\n" + line + "\n")
		if err != nil || rr == nil {
			return nil, fmt.Errorf("zone.records %q: %v", line, err)
		}
		rr.Header().Name = strings.ToLower(rr.Header().Name)
		if !dns.IsSubDomain(d.zone, rr.Header().Name) {
			return nil, fmt.Errorf("zone.records %q: outside %s", line, d.zone)
		}
		if t := rr.Header().Rrtype; t == dns.TypeSOA || (t == dns.TypeNS && rr.Header().Name == d.zone) {
			return nil, fmt.Errorf("zone.records %q: SOA and apex NS are generated, remove this line", line)
		}
		d.addStatic(rr)
	}
	return d, nil
}

func (d *DNSServer) addStatic(rr dns.RR) {
	n := rr.Header().Name
	d.static[n] = append(d.static[n], rr)
}

// StaticLabels returns first labels used by static records, so nobody can
// register a name that the zone itself already uses.
func (d *DNSServer) StaticLabels() []string {
	var out []string
	for name := range d.static {
		if name == d.zone {
			continue
		}
		rel := strings.TrimSuffix(name, "."+d.zone)
		parts := strings.Split(rel, ".")
		out = append(out, parts[len(parts)-1])
	}
	return out
}

func (d *DNSServer) soa() (*dns.SOA, error) {
	serial, err := d.store.Serial()
	if err != nil {
		return nil, err
	}
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: d.zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:      dns.Fqdn(strings.ToLower(d.cfg.Zone.Nameservers[0])),
		Mbox:    dns.Fqdn(strings.ToLower(d.cfg.Zone.Hostmaster)),
		Serial:  serial,
		Refresh: d.cfg.Zone.Refresh,
		Retry:   120,
		Expire:  1209600,
		Minttl:  60,
	}, nil
}

func (d *DNSServer) hostRRs(h Host) []dns.RR {
	name := h.Name + "." + d.zone
	var out []dns.RR
	if ip := net.ParseIP(h.IPv4).To4(); ip != nil {
		out = append(out, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: d.cfg.Zone.TTL}, A: ip})
	}
	if ip := net.ParseIP(h.IPv6); ip != nil && ip.To4() == nil {
		out = append(out, &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: d.cfg.Zone.TTL}, AAAA: ip})
	}
	return out
}

// Start binds every listen address (UDP and TCP) and serves in the background.
func (d *DNSServer) Start() error {
	mux := dns.NewServeMux()
	mux.HandleFunc(d.zone, d.handle)
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) { d.rcode(w, r, dns.RcodeRefused) })
	var tsig map[string]string
	if d.cfg.DNS.TSIGName != "" {
		tsig = map[string]string{d.cfg.DNS.TSIGName: d.cfg.DNS.TSIGSecret}
	}
	for _, addr := range d.cfg.DNS.Listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("dns listen udp %s: %w", addr, err)
		}
		// Reuse the UDP port for TCP so ":0" works in tests.
		l, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			return fmt.Errorf("dns listen tcp %s: %w", addr, err)
		}
		u := &dns.Server{PacketConn: pc, Handler: mux, TsigSecret: tsig}
		t := &dns.Server{Listener: l, Handler: mux, TsigSecret: tsig, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
		d.srvs = append(d.srvs, u, t)
		go func() { _ = u.ActivateAndServe() }()
		go func() { _ = t.ActivateAndServe() }()
		log.Printf("dns: primary for %s on %s (udp+tcp)", d.zone, pc.LocalAddr())
	}
	return nil
}

// Addr returns the first bound address (for tests).
func (d *DNSServer) Addr() string { return d.srvs[0].PacketConn.LocalAddr().String() }

func (d *DNSServer) Shutdown() {
	for _, s := range d.srvs {
		_ = s.Shutdown()
	}
}

func (d *DNSServer) rcode(w dns.ResponseWriter, r *dns.Msg, rc int) {
	m := new(dns.Msg)
	m.SetRcode(r, rc)
	_ = w.WriteMsg(m)
}

func (d *DNSServer) handle(w dns.ResponseWriter, r *dns.Msg) {
	if r.Opcode != dns.OpcodeQuery {
		d.rcode(w, r, dns.RcodeNotImplemented)
		return
	}
	if len(r.Question) != 1 || r.Question[0].Qclass != dns.ClassINET {
		d.rcode(w, r, dns.RcodeRefused)
		return
	}
	q := r.Question[0]
	_, tcp := w.RemoteAddr().(*net.TCPAddr)
	if q.Qtype == dns.TypeAXFR || (q.Qtype == dns.TypeIXFR && tcp) {
		d.transfer(w, r)
		return
	}
	soa, err := d.soa()
	if err != nil {
		log.Printf("dns: %v", err)
		d.rcode(w, r, dns.RcodeServerFailure)
		return
	}
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Compress = true

	name := strings.ToLower(q.Name)
	if q.Qtype == dns.TypeIXFR { // over UDP: answer with the SOA, client retries by TCP
		m.Answer = []dns.RR{soa}
	} else {
		rrs, exists, err := d.lookup(name, soa)
		if err != nil {
			log.Printf("dns: %v", err)
			d.rcode(w, r, dns.RcodeServerFailure)
			return
		}
		for _, rr := range rrs {
			if t := rr.Header().Rrtype; q.Qtype == dns.TypeANY || t == q.Qtype || t == dns.TypeCNAME {
				m.Answer = append(m.Answer, rr)
			}
		}
		if !exists {
			m.Rcode = dns.RcodeNameError
		}
		if len(m.Answer) == 0 {
			m.Ns = []dns.RR{soa}
		}
	}
	if opt := r.IsEdns0(); opt != nil {
		m.SetEdns0(1232, false)
	}
	if !tcp {
		size := dns.MinMsgSize
		if opt := r.IsEdns0(); opt != nil && int(opt.UDPSize()) > size {
			size = min(int(opt.UDPSize()), 1232)
		}
		m.Truncate(size)
	}
	if ts := r.IsTsig(); ts != nil && w.TsigStatus() == nil {
		m.SetTsig(ts.Hdr.Name, ts.Algorithm, 300, time.Now().Unix())
	}
	_ = w.WriteMsg(m)
}

// lookup returns every record at name and whether the name exists.
func (d *DNSServer) lookup(name string, soa *dns.SOA) ([]dns.RR, bool, error) {
	var rrs []dns.RR
	if name == d.zone {
		rrs = append(rrs, soa)
	}
	rrs = append(rrs, d.static[name]...)
	if label, ok := normalizeHost(name, d.zone); ok && label+"."+d.zone == name {
		h, err := d.store.Get(label)
		if err != nil && err != ErrNotFound {
			return nil, false, err
		}
		if err == nil {
			rrs = append(rrs, d.hostRRs(h)...)
		}
	}
	if len(rrs) > 0 {
		return rrs, true, nil
	}
	// A name with static records beneath it exists but is empty.
	for n := range d.static {
		if strings.HasSuffix(n, "."+name) {
			return nil, true, nil
		}
	}
	return nil, false, nil
}

func (d *DNSServer) transferAllowed(w dns.ResponseWriter, r *dns.Msg) (string, bool) {
	ap, err := netip.ParseAddrPort(w.RemoteAddr().String())
	if err != nil {
		return "bad peer address", false
	}
	if len(d.allow) > 0 && !inPrefixes(d.allow, ap.Addr()) {
		return "address not in allow_transfer", false
	}
	if d.cfg.DNS.TSIGName != "" {
		ts := r.IsTsig()
		switch {
		case ts == nil:
			return "missing TSIG", false
		case w.TsigStatus() != nil:
			return "bad TSIG: " + w.TsigStatus().Error(), false
		case strings.ToLower(ts.Hdr.Name) != d.cfg.DNS.TSIGName, strings.ToLower(ts.Algorithm) != d.cfg.DNS.TSIGAlgorithm:
			return "wrong TSIG key or algorithm", false
		}
	} else if len(d.allow) == 0 {
		return "no allow_transfer or TSIG configured", false
	}
	return "", true
}

func (d *DNSServer) transfer(w dns.ResponseWriter, r *dns.Msg) {
	peer := w.RemoteAddr().String()
	if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
		d.rcode(w, r, dns.RcodeRefused)
		return
	}
	if why, ok := d.transferAllowed(w, r); !ok {
		log.Printf("dns: transfer refused for %s: %s", peer, why)
		d.rcode(w, r, dns.RcodeRefused)
		return
	}
	soa, err := d.soa()
	if err != nil {
		d.rcode(w, r, dns.RcodeServerFailure)
		return
	}
	hosts, err := d.store.Published()
	if err != nil {
		log.Printf("dns: transfer: %v", err)
		d.rcode(w, r, dns.RcodeServerFailure)
		return
	}
	// Re-read the serial after the host list: if an update landed between
	// the two reads, do it again so serial and contents always agree.
	if again, err := d.soa(); err != nil || again.Serial != soa.Serial {
		d.transfer(w, r)
		return
	}
	rrs := []dns.RR{soa}
	for _, set := range d.static {
		rrs = append(rrs, set...)
	}
	for _, h := range hosts {
		rrs = append(rrs, d.hostRRs(h)...)
	}
	rrs = append(rrs, soa)

	const chunk = 300
	ch := make(chan *dns.Envelope, len(rrs)/chunk+1)
	for i := 0; i < len(rrs); i += chunk {
		ch <- &dns.Envelope{RR: rrs[i:min(i+chunk, len(rrs))]}
	}
	close(ch)
	if err := new(dns.Transfer).Out(w, r, ch); err != nil {
		log.Printf("dns: transfer to %s failed: %v", peer, err)
		return
	}
	d.mu.Lock()
	d.lastXfer, d.lastXferPeer, d.lastXferSer = time.Now(), peer, soa.Serial
	d.mu.Unlock()
	if err := d.store.SetLastTransfer(soa.Serial, time.Now()); err != nil {
		log.Printf("dns: could not record transfer: %v", err)
	}
	log.Printf("dns: transferred serial %d (%d records) to %s", soa.Serial, len(rrs)-1, peer)
}

// ---- NOTIFY ---------------------------------------------------------------

// NotifyLoop watches the serial and tells the secondaries when it moves, at
// most once per notify_min_interval. It polls the database rather than
// taking callbacks, so changes made with the CLI are picked up too.
func (d *DNSServer) NotifyLoop(stop <-chan struct{}) {
	if len(d.cfg.DNS.Notify) == 0 {
		return
	}
	minGap := time.Duration(d.cfg.DNS.NotifyMinInterval) * time.Second
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		serial, err := d.store.Serial()
		if err != nil {
			continue
		}
		d.mu.Lock()
		due := serial != d.notifiedSer && time.Since(d.lastNotify) >= minGap
		d.mu.Unlock()
		if !due {
			continue
		}
		ok := d.notifyAll()
		d.mu.Lock()
		d.lastNotify, d.notifyOK = time.Now(), ok
		if ok {
			d.notifiedSer = serial
		}
		d.mu.Unlock()
	}
}

func (d *DNSServer) notifyAll() bool {
	ok := true
	for _, target := range d.cfg.DNS.Notify {
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(target, "53")
		}
		m := new(dns.Msg)
		m.SetNotify(d.zone)
		c := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
		resp, _, err := c.Exchange(m, target)
		switch {
		case err != nil:
			log.Printf("dns: notify %s: %v", target, err)
			ok = false
		case resp.Rcode != dns.RcodeSuccess:
			log.Printf("dns: notify %s: %s", target, dns.RcodeToString[resp.Rcode])
			ok = false
		}
	}
	return ok
}

// SyncStatus is what the status page shows about the secondaries.
type SyncStatus struct {
	LastTransfer       time.Time
	LastTransferSerial uint32
	LastNotify         time.Time
	NotifyOK           bool
}

func (d *DNSServer) Status() SyncStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	return SyncStatus{d.lastXfer, d.lastXferSer, d.lastNotify, d.notifyOK}
}
