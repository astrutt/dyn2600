package main

import (
	"regexp"
	"strings"
)

// A hostname label users may claim: 3-32 chars, letters/digits/hyphen,
// no leading or trailing hyphen, no "--" in positions 3-4 (punycode).
var labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`)

var defaultReserved = []string{
	"www", "web", "ftp", "mail", "smtp", "imap", "pop", "pop3", "mx", "ns", "ns1", "ns2", "ns3", "ns4", "ns5",
	"dns", "irc", "ircs", "chat", "api", "admin", "administrator", "root", "hostmaster", "postmaster",
	"webmaster", "abuse", "security", "noc", "support", "help", "info", "status", "stats", "dyn", "update",
	"ipv4", "ipv6", "ip4", "ip6", "localhost", "localdomain", "wpad", "isatap", "autodiscover", "autoconfig",
	"oper", "opers", "services", "nickserv", "chanserv", "staff", "official", "login", "auth", "account",
	"2600", "2600net", "wpm", "test", "example", "invalid", "local",
}

// normalizeHost turns "Foo", "foo.dyn.2600.chat" or "foo.dyn.2600.chat." into
// the bare label "foo". ok is false when the name is not a single valid label
// directly under the zone.
func normalizeHost(in, zone string) (label string, ok bool) {
	s := strings.ToLower(strings.TrimSpace(in))
	s = strings.TrimSuffix(s, ".")
	z := strings.TrimSuffix(zone, ".")
	s = strings.TrimSuffix(s, "."+z)
	if !labelRe.MatchString(s) || (len(s) >= 4 && s[2:4] == "--") {
		return "", false
	}
	return s, true
}

// glob matches s against a pattern where * is any run and ? any one byte.
// Case-insensitive. Used for IRC hostmasks, where path.Match's handling of
// '/' and '[' would be wrong.
func glob(pattern, s string) bool {
	p, t := strings.ToLower(pattern), strings.ToLower(s)
	var pi, ti, star, mark = 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
