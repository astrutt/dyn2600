package main

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/miekg/dns"
)

// Config is the whole service configuration, loaded from one TOML file.
type Config struct {
	DataDir string       `toml:"data_dir"`
	Zone    ZoneConfig   `toml:"zone"`
	DNS     DNSConfig    `toml:"dns"`
	HTTP    HTTPConfig   `toml:"http"`
	IRC     IRCConfig    `toml:"irc"`
	Limits  LimitsConfig `toml:"limits"`
}

type ZoneConfig struct {
	Name        string   `toml:"name"`        // dyn.2600.chat
	Nameservers []string `toml:"nameservers"` // public NS set (HE)
	Hostmaster  string   `toml:"hostmaster"`  // SOA RNAME, e.g. hostmaster.2600.chat
	TTL         uint32   `toml:"ttl"`         // TTL of user records
	Refresh     uint32   `toml:"refresh"`     // SOA refresh
	Records     []string `toml:"records"`     // static records, zone-file syntax
	Reserved    []string `toml:"reserved"`    // extra labels nobody may register
}

type DNSConfig struct {
	Listen            []string `toml:"listen"`
	TSIGName          string   `toml:"tsig_name"`
	TSIGSecret        string   `toml:"tsig_secret"`
	TSIGAlgorithm     string   `toml:"tsig_algorithm"`
	AllowTransfer     []string `toml:"allow_transfer"`
	Notify            []string `toml:"notify"`
	NotifyMinInterval int      `toml:"notify_min_interval"` // seconds
}

type HTTPConfig struct {
	Listen         string   `toml:"listen"`
	PublicURL      string   `toml:"public_url"`
	TrustedProxies []string `toml:"trusted_proxies"`
	ClientIPHeader string   `toml:"client_ip_header"`
	AllowPrivate   bool     `toml:"allow_private"`
}

type IRCConfig struct {
	Enabled  bool     `toml:"enabled"`
	Network  string   `toml:"network"`
	Server   string   `toml:"server"`
	TLS      bool     `toml:"tls"`
	Nick     string   `toml:"nick"`
	User     string   `toml:"user"`
	Realname string   `toml:"realname"`
	Password string   `toml:"password"`
	Channels []string `toml:"channels"`
	Perform  []string `toml:"perform"`
	Admins   []string `toml:"admins"`
	// RequireAccount limits "register" to people identified with NickServ.
	RequireAccount bool `toml:"require_account"`
	// Colors turns mIRC colours on (the default) or off everywhere. The
	// unicode symbols stay either way.
	Colors *bool        `toml:"colors"`
	Social SocialConfig `toml:"social"`
}

// SocialConfig is what the bot does in channels beyond answering "!dyn".
// All of it is off unless Enabled is set.
type SocialConfig struct {
	Enabled        bool     `toml:"enabled"`
	Channels       []string `toml:"channels"`         // subset of irc.channels; empty = all
	Greet          *bool    `toml:"greet"`            // welcome each nick once, ever
	Greetings      []string `toml:"greetings"`        // rotated; empty = built in
	GreetIgnore    []string `toml:"greet_ignore"`     // nick!user@host globs never greeted
	AdvertHours    float64  `toml:"advert_hours"`     // negative = never
	AdvertMinLines int      `toml:"advert_min_lines"` // only after this much conversation
	Adverts        []string `toml:"adverts"`          // rotated; empty = built in
	Topic          *bool    `toml:"topic"`            // keep a "[🌐 ...]" segment in the topic
	TopicHours     float64  `toml:"topic_hours"`      // at most one topic change per this long
	TopicText      string   `toml:"topic_text"`
	Announce       *bool    `toml:"announce"`  // new registrations and milestones, as counts
	DigestAt       string   `toml:"digest_at"` // daily numbers at "HH:MM" UTC, or "off"

	digestMin int // minutes after midnight UTC, -1 = off
}

type LimitsConfig struct {
	MaxHostsPerUser int `toml:"max_hosts_per_user"`
	ExpireDays      int `toml:"expire_days"`
}

func LoadConfig(path string) (*Config, error) {
	c := &Config{}
	if _, err := toml.DecodeFile(path, c); err != nil {
		return nil, err
	}
	if err := c.finish(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// finish applies defaults and validates.
func (c *Config) finish() error {
	if c.DataDir == "" {
		c.DataDir = "/var/lib/dyn2600"
	}
	z := &c.Zone
	if z.Name == "" {
		return fmt.Errorf("zone.name is required")
	}
	z.Name = strings.ToLower(dns.Fqdn(z.Name))
	if _, ok := dns.IsDomainName(z.Name); !ok {
		return fmt.Errorf("zone.name %q is not a domain name", z.Name)
	}
	if len(z.Nameservers) == 0 {
		z.Nameservers = []string{"ns1.he.net", "ns2.he.net", "ns3.he.net", "ns4.he.net", "ns5.he.net"}
	}
	if z.Hostmaster == "" {
		z.Hostmaster = "hostmaster." + z.Name
	}
	if z.TTL == 0 {
		z.TTL = 60
	}
	if z.Refresh == 0 {
		z.Refresh = 300
	}
	d := &c.DNS
	if len(d.Listen) == 0 {
		d.Listen = []string{"127.0.0.1:5353"}
	}
	if d.TSIGAlgorithm == "" {
		d.TSIGAlgorithm = "hmac-sha256"
	}
	d.TSIGAlgorithm = dns.Fqdn(strings.ToLower(d.TSIGAlgorithm))
	switch d.TSIGAlgorithm {
	case dns.HmacSHA1, dns.HmacSHA224, dns.HmacSHA256, dns.HmacSHA384, dns.HmacSHA512:
	default:
		return fmt.Errorf("dns.tsig_algorithm %q not supported", d.TSIGAlgorithm)
	}
	if d.TSIGName != "" {
		d.TSIGName = strings.ToLower(dns.Fqdn(d.TSIGName))
		if _, err := base64.StdEncoding.DecodeString(d.TSIGSecret); err != nil || d.TSIGSecret == "" {
			return fmt.Errorf("dns.tsig_secret must be base64 (generate one with: dyn2600 keygen)")
		}
	}
	if _, err := parsePrefixes(d.AllowTransfer); err != nil {
		return fmt.Errorf("dns.allow_transfer: %w", err)
	}
	if d.NotifyMinInterval <= 0 {
		d.NotifyMinInterval = 30
	}
	h := &c.HTTP
	if h.Listen == "" {
		h.Listen = "127.0.0.1:8053"
	}
	if h.PublicURL == "" {
		h.PublicURL = "https://" + strings.TrimSuffix(z.Name, ".")
	}
	h.PublicURL = strings.TrimRight(h.PublicURL, "/")
	if h.ClientIPHeader == "" {
		h.ClientIPHeader = "X-Forwarded-For"
	}
	if _, err := parsePrefixes(h.TrustedProxies); err != nil {
		return fmt.Errorf("http.trusted_proxies: %w", err)
	}
	i := &c.IRC
	if i.Nick == "" {
		i.Nick = "dyn"
	}
	if i.User == "" {
		i.User = "dyn"
	}
	if i.Realname == "" {
		i.Realname = "dynamic DNS for " + strings.TrimSuffix(z.Name, ".")
	}
	if i.Network == "" {
		i.Network = "2600net"
	}
	if i.Enabled && i.Server == "" {
		return fmt.Errorf("irc.server is required when irc.enabled = true")
	}
	yes := true
	if i.Colors == nil {
		i.Colors = &yes
	}
	s := &i.Social
	for _, p := range []**bool{&s.Greet, &s.Topic, &s.Announce} {
		if *p == nil {
			*p = &yes
		}
	}
	if len(s.Greetings) == 0 {
		s.Greetings = defaultGreetings
	}
	if len(s.Adverts) == 0 {
		s.Adverts = defaultAdverts
	}
	if s.AdvertHours == 0 {
		s.AdvertHours = 8
	}
	if s.AdvertMinLines == 0 {
		s.AdvertMinLines = 25
	}
	if s.TopicHours <= 0 {
		s.TopicHours = 12
	}
	if s.TopicText == "" {
		s.TopicText = defaultTopicText
	}
	switch s.DigestAt {
	case "":
		s.digestMin = 17 * 60
	case "off":
		s.digestMin = -1
	default:
		t, err := time.Parse("15:04", s.DigestAt)
		if err != nil {
			return fmt.Errorf(`irc.social.digest_at %q: want "HH:MM" (UTC) or "off"`, s.DigestAt)
		}
		s.digestMin = t.Hour()*60 + t.Minute()
	}
	if c.Limits.MaxHostsPerUser == 0 {
		c.Limits.MaxHostsPerUser = 3
	}
	if c.Limits.ExpireDays == 0 {
		c.Limits.ExpireDays = 90
	}
	return nil
}

// parsePrefixes accepts CIDRs and bare addresses.
func parsePrefixes(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range in {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or CIDR", s)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func inPrefixes(ps []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
