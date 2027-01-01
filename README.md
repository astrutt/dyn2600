# dyn2600

Public dynamic DNS for 2600net: `name.dyn.2600.chat`, claimed on IRC, updated by any dyndns client, served by Hurricane Electric's nameservers.

One Go binary, one SQLite file, no other daemons.

```
 IRC user ──/msg dyn register mybox──▶ ┌──────────────────────────┐
                                       │ dyn2600                  │
 router / ddclient / curl              │  IRC bot                 │
   └─ https://dyn.2600.chat ─▶ nginx ─▶│  HTTP: update API + site │
                                       │  DNS: hidden primary     │──NOTIFY──▶ ns1.he.net
                                       │  SQLite                  │◀──AXFR+TSIG── slave.dns.he.net
                                       └──────────────────────────┘
 resolvers ──▶ ns1–ns5.he.net  (the only servers the public ever queries)
```

- **Cloudflare** keeps `2600.chat`. It only gains five NS records that delegate `dyn` to HE.
- **Hurricane Electric** holds `dyn.2600.chat` as a secondary (slave) zone and answers the world.
- **This server** owns the zone data. It is not in the NS set; only HE talks to its port 53.

## What is in the box

| File | Purpose |
|---|---|
| `main.go` | Wiring, CLI commands, expiry janitor |
| `store.go` | SQLite: hosts, tokens (hashed), zone serial, hourly stats |
| `dnsserver.go` | Hidden primary: SOA/queries, AXFR with TSIG, NOTIFY |
| `httpapi.go` | `/nic/update` (dyndns2), status page, `/api/stats`, `/ip`, rate limits |
| `ircbot.go` | The registration bot |
| `social.go` | The bot in channels: greetings, adverts, topic, announcements, colours |
| `web/index.html` | Status page template (embedded in the binary, no JavaScript) |
| `deploy/` | systemd unit, nginx and Apache vhosts |

## Install

Needs Go 1.26 or newer to build (older Go fetches it automatically). The result is a static binary.

```sh
make test            # optional, about 30 s
sudo make install    # binary, user, /etc/dyn2600/config.toml, systemd unit
dyn2600 keygen       # paste into dns.tsig_secret
sudoedit /etc/dyn2600/config.toml
```

In the config, set at least:

- `zone.records`: rodent's public static IPv4 (and IPv6 if enabled) for `@`, `ipv4`, `ipv6`
- `dns.listen`: the instance's **private** IP, port 53 (Lightsail NATs the public one)
- `dns.tsig_secret`
- `irc.server`, `irc.nick`, `irc.admins`

Start with `irc.enabled = false` until DNS works end to end.

```sh
sudo systemctl enable --now dyn2600
journalctl -u dyn2600 -f
dig @YOUR.PUBLIC.IP dyn.2600.chat SOA +norec    # should answer with aa
```

## Go-live checklist

Do these in order; each step depends on the one before.

1. **Firewall.** The server is `rodent.2600.chat` on Lightsail, which must have a static IP attached. In the Lightsail console, Networking tab, add two rules (DNS TCP 53 and DNS UDP 53) restricted to source IPs, and the same under the IPv6 firewall if you use it. Allow them only from HE's transfer hosts (`216.218.133.2`, `2001:470:600::2`; confirm against the addresses HE shows when you add the zone). Nothing else needs port 53.
2. **Cloudflare.** In the `2600.chat` zone add five NS records, name `dyn`, targets `ns1.he.net` … `ns5.he.net`. Remove any existing `dyn` A/AAAA/CNAME record. NS records cannot be proxied.
3. **Hurricane Electric.** At dns.he.net choose "Add a new slave", domain `dyn.2600.chat`, master = rodent's public static IPv4. If the zone already exists at HE as a regular zone, delete it first: it has to be a slave zone, and the apex A record comes from `zone.records` here. Enter the TSIG key name (`dyn2600-he`), the secret, and the algorithm, matching `tsig_algorithm` in the config. If HE offers a different algorithm list, change the config to match.
4. **Verify.** The log should show `dns: transferred serial … to 216.218.133.2`. Then:
   ```sh
   dig @ns1.he.net dyn.2600.chat SOA +norec
   dig dyn.2600.chat A
   ```
5. **TLS and web.** Once `dyn.2600.chat` resolves:
   ```sh
   certbot certonly --webroot -w /var/www/letsencrypt \
     -d dyn.2600.chat -d ipv4.dyn.2600.chat -d ipv6.dyn.2600.chat
   ```
   On rodent: `a2enmod proxy proxy_http ssl headers rewrite`, install `deploy/apache-dyn.2600.chat.conf`, `a2ensite`, reload. It is a separate vhost and leaves the existing sites alone. (An nginx equivalent is included for other hosts.)
6. **Smoke test** without IRC:
   ```sh
   sudo -u dyn2600 dyn2600 add testbox          # prints a token
   curl 'https://dyn.2600.chat/nic/update?hostname=testbox&password=TOKEN'
   dig testbox.dyn.2600.chat A                  # time how long this takes to appear
   sudo -u dyn2600 dyn2600 del testbox
   ```
7. **IRC.** Set `irc.enabled = true`, restart, `/msg dyn help`.

## How users use it

```
/msg dyn register mybox        → token (shown once)
curl 'https://dyn.2600.chat/nic/update?hostname=mybox&password=TOKEN'
```

The endpoint speaks dyndns2, so ddclient, inadyn and router "custom DDNS" settings work: server `dyn.2600.chat`, username = hostname, password = token. The status page has copy-paste examples.

Replies: `good ADDR`, `nochg ADDR`, `badauth`, `nohost`, `notfqdn`, `badip`, `abuse`, `911`.

## Operating it

```sh
sudo -u dyn2600 dyn2600 list            # every host, owner, last update
sudo -u dyn2600 dyn2600 block NAME      # remove and prevent re-registration
sudo -u dyn2600 dyn2600 token NAME      # issue a new token for someone who lost theirs
```

CLI changes are picked up by the running service within seconds. IRC admins (see `irc.admins`) get `adel`, `block`, `unblock`, `owner`, `stats`. They can also `register` a reserved name (the built-in list with `www`, `mail`, `wpm` and the like, and `zone.reserved`) for one of the network's own machines; names used by the zone's records stay refused for everyone, and a name somebody already has stays theirs. `dyn2600 add NAME` on the server checks none of these lists.

**Backup:** `/var/lib/dyn2600/dyn2600.db` (plus `-wal`). `sqlite3 dyn2600.db ".backup out.db"` is safe while running. Tokens are stored as SHA-256 hashes, so a leaked backup does not leak working tokens.

**Moving servers:** copy the config and database, start the service, change the master IP at HE. HE keeps answering from its copy in the meantime.

## The bot in channels

The bot always answers `!dyn` (a pointer to the service) and `!dyn stats` (the 24-hour numbers) in its channels, at most twice in a row and then once per 20 seconds. With `[irc.social] enabled = true` it also:

| What | When | Example |
|---|---|---|
| Greets newcomers | Once per nick, ever, 4 s after the join. Not during a netsplit rejoin, not people already present when the bot first arrived, at most one greeting per 20 s. | `👋 Welcome to #2600, zer0! Free hostnames for 2600net folks ▸ zer0.dyn.2600.chat ▸ /msg dyn help` |
| Advertises | One rotating line per `advert_hours` (8), and only after `advert_min_lines` (25) of conversation since the last one. | `🏠 Home IP keeps changing? Pin it to a name that follows you ▸ /msg dyn register <name> ▸ https://dyn.2600.chat` |
| Keeps the topic current | Its own bracketed segment at the end of the topic, at most once per `topic_hours` (12), only when the text changes. | `Welcome to #2600 \| be nice [🌐 dyn.2600.chat ▸ 42 live ▸ /msg dyn help]` |
| Announces registrations | A count, batched to one line per 10 minutes; round numbers get a milestone line. | `✨ A new hostname was just claimed on dyn.2600.chat ▸ 43 registered ▸ /msg dyn help to get yours` |
| Posts a daily digest | At `digest_at` UTC (17:00). | `📊 dyn.2600.chat last 24 h ▸ 42 hostnames live ▸ 9 address changes ▸ 1204 check-ins ▁▂▂▃▅█▅▃ ▸ 2 new` |

Each part has its own switch in `[irc.social]`; see `config.example.toml`, which also shows how to replace the built-in wording.

- **Nothing sensitive.** Channel lines carry the same aggregate numbers as the status page. Hostnames, owners and addresses are only ever sent by private notice to the owner or an admin.
- **Topic rights.** Setting a topic needs ops on a `+t` channel, so register the bot's nick and give it auto-op through ChanServ. Without them the bot logs one line and stops trying. The bot only touches its own `[🌐 ...]` segment, and if an operator removes that segment it stays out until the service restarts.
- **Version.** The bot answers CTCP VERSION with the dyn2600 version, its IRC client (built in, no library), the Go version and the platform. The same version is in the status page footer, in `/api/stats` and in `dyn2600 version`.
- **Colours.** mIRC colours plus unicode symbols. `irc.colors = false` drops the colours everywhere; a `+c` channel is detected on the first refused line (which is lost) and gets plain text from then on.
- **Who has been greeted** is a list of lower-cased nicks in the database (`greeted` table), so restarts do not greet anyone twice.

## Design decisions worth knowing

- **Who may register.** Anyone who can message the bot on 2600net, or with `irc.require_account = true` only people identified with NickServ (WHOIS numeric 330 or 307); admins are exempt and existing names are untouched. Limits are per services account if the network reports one in WHOIS (numeric 330), otherwise per visible host.
- **Who may manage a name.** The token holder. Without services a hostmask proves little (shared shells, web gateways), so `info`, `token` and `delete` need the token unless the caller is logged in to the same account that registered. Lost tokens go through an admin.
- **Client address.** Taken from the TCP peer, or from `client_ip_header` only when the peer is in `trusted_proxies`. The nginx file overwrites the header rather than appending.
- **Private addresses** (RFC 1918, loopback, link-local, CGNAT) are refused so the zone cannot be used for DNS-rebinding tricks. `allow_private = true` turns that off.
- **Stats are aggregate only.** The site never lists hostnames or addresses.
- **Propagation.** A change bumps the serial; NOTIFYs are batched to one per `notify_min_interval`. HE rate-limits NOTIFY, so if changes lag, raise that interval rather than lower it; `zone.refresh` (300 s) is the fallback poll.
- **Scale.** Updates are one small SQLite transaction; AXFR was tested with 2,500 hosts. The first limit you would hit is HE's, not this program's.

## Not included (yet)

- TXT records for ACME DNS-01 (users can still get certificates by HTTP-01).
- DNSSEC.
- A web sign-up; registration is IRC or CLI only.
