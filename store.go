package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrExists   = errors.New("name already taken")
	ErrBlocked  = errors.New("name is not available")
	ErrLimit    = errors.New("host limit reached")
	ErrNotFound = errors.New("no such host")
	ErrAuth     = errors.New("bad hostname or token")
)

type Host struct {
	Name         string
	OwnerNick    string
	OwnerAccount string
	OwnerMask    string // user@host at registration time
	OwnerKey     string // what the per-user limit counts against
	IPv4, IPv6   string
	Created      int64
	Changed      int64 // last time an address actually changed
	Seen         int64 // last authenticated update
	Updates      int64
}

type Store struct {
	db  *sql.DB
	now func() time.Time
}

const schema = `
CREATE TABLE IF NOT EXISTS hosts(
  name          TEXT PRIMARY KEY,
  token_hash    TEXT NOT NULL,
  owner_nick    TEXT NOT NULL DEFAULT '',
  owner_account TEXT NOT NULL DEFAULT '',
  owner_mask    TEXT NOT NULL DEFAULT '',
  owner_key     TEXT NOT NULL DEFAULT '',
  ipv4          TEXT NOT NULL DEFAULT '',
  ipv6          TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  changed_at    INTEGER NOT NULL DEFAULT 0,
  seen_at       INTEGER NOT NULL DEFAULT 0,
  updates       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS hosts_owner ON hosts(owner_key);
CREATE TABLE IF NOT EXISTS blocked(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS greeted(nick TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS stats(
  hour          INTEGER PRIMARY KEY,
  updates       INTEGER NOT NULL DEFAULT 0,
  changes       INTEGER NOT NULL DEFAULT 0,
  registrations INTEGER NOT NULL DEFAULT 0
);`

func OpenStore(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; reads are tiny
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, now: time.Now}
	if _, err := s.Serial(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func newToken() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func tokenOK(hash, token string) bool {
	return subtle.ConstantTimeCompare([]byte(hash), []byte(hashToken(token))) == 1
}

// ---- serial -------------------------------------------------------------

type execer interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

func readSerial(q execer) (uint32, bool, error) {
	var v string
	err := q.QueryRow(`SELECT v FROM meta WHERE k='serial'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseUint(v, 10, 32)
	return uint32(n), true, err
}

// Serial returns the zone serial, creating it on first use.
func (s *Store) Serial() (uint32, error) {
	n, ok, err := readSerial(s.db)
	if err != nil || ok {
		return n, err
	}
	n = uint32(s.now().Unix())
	_, err = s.db.Exec(`INSERT OR IGNORE INTO meta(k,v) VALUES('serial',?)`, strconv.FormatUint(uint64(n), 10))
	return n, err
}

// bump advances the serial: at least +1, and never behind the clock, so a
// restored backup still moves forward.
// SetLastTransfer records the most recent zone transfer to a secondary, so
// the status page still knows about it after a restart.
func (s *Store) SetLastTransfer(serial uint32, at time.Time) error {
	_, err := s.db.Exec(`INSERT INTO meta(k,v) VALUES('last_transfer',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		fmt.Sprintf("%d %d", serial, at.Unix()))
	return err
}

// LastTransfer returns what SetLastTransfer stored; the time is zero if no
// transfer has ever been recorded.
func (s *Store) LastTransfer() (serial uint32, at time.Time) {
	var v string
	if err := s.db.QueryRow(`SELECT v FROM meta WHERE k='last_transfer'`).Scan(&v); err != nil {
		return 0, time.Time{}
	}
	var unix int64
	if _, err := fmt.Sscanf(v, "%d %d", &serial, &unix); err != nil || unix <= 0 {
		return 0, time.Time{}
	}
	return serial, time.Unix(unix, 0)
}

func (s *Store) bump(tx *sql.Tx) error {
	old, _, err := readSerial(tx)
	if err != nil {
		return err
	}
	n := old + 1
	if t := uint32(s.now().Unix()); t > n {
		n = t
	}
	_, err = tx.Exec(`INSERT INTO meta(k,v) VALUES('serial',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		strconv.FormatUint(uint64(n), 10))
	return err
}

func (s *Store) count(tx *sql.Tx, col string) error {
	hour := s.now().Unix() / 3600 * 3600
	_, err := tx.Exec(`INSERT INTO stats(hour,`+col+`) VALUES(?,1) ON CONFLICT(hour) DO UPDATE SET `+col+`=`+col+`+1`, hour)
	return err
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---- greetings ----------------------------------------------------------

// MarkGreeted records that nick has had its welcome. first is true the first
// time only, so the bot greets each nick once, restarts included.
func (s *Store) MarkGreeted(nick string) (first bool, err error) {
	r, err := s.db.Exec(`INSERT OR IGNORE INTO greeted(nick,at) VALUES(?,?)`, strings.ToLower(nick), s.now().Unix())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// MarkGreetedAll marks a channel's worth of nicks in one transaction.
func (s *Store) MarkGreetedAll(nicks []string) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, n := range nicks {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO greeted(nick,at) VALUES(?,?)`, strings.ToLower(n), s.now().Unix()); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---- hosts --------------------------------------------------------------

// Register claims name for an owner and returns the one-time-visible token.
// max <= 0 disables the per-owner limit.
func (s *Store) Register(name, nick, account, mask, ownerKey string, max int) (string, error) {
	token := newToken()
	err := s.tx(func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM blocked WHERE name=?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrBlocked
		}
		if err := tx.QueryRow(`SELECT count(*) FROM hosts WHERE name=?`, name).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrExists
		}
		if max > 0 && ownerKey != "" {
			if err := tx.QueryRow(`SELECT count(*) FROM hosts WHERE owner_key=?`, ownerKey).Scan(&n); err != nil {
				return err
			}
			if n >= max {
				return ErrLimit
			}
		}
		if _, err := tx.Exec(`INSERT INTO hosts(name,token_hash,owner_nick,owner_account,owner_mask,owner_key,created_at)
			VALUES(?,?,?,?,?,?,?)`, name, hashToken(token), nick, account, mask, ownerKey, s.now().Unix()); err != nil {
			return err
		}
		return s.count(tx, "registrations")
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Update authenticates and applies an address update. v4/v6 nil means
// "leave that family alone"; a pointer to "" removes the record.
func (s *Store) Update(name, token string, v4, v6 *string) (changed bool, h Host, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		var hash string
		e := tx.QueryRow(`SELECT token_hash, ipv4, ipv6 FROM hosts WHERE name=?`, name).Scan(&hash, &h.IPv4, &h.IPv6)
		if errors.Is(e, sql.ErrNoRows) {
			tokenOK(strings.Repeat("0", 64), token) // same work either way
			return ErrAuth
		}
		if e != nil {
			return e
		}
		if !tokenOK(hash, token) {
			return ErrAuth
		}
		h.Name = name
		n4, n6 := h.IPv4, h.IPv6
		if v4 != nil {
			n4 = *v4
		}
		if v6 != nil {
			n6 = *v6
		}
		now := s.now().Unix()
		if n4 != h.IPv4 || n6 != h.IPv6 {
			changed = true
			h.IPv4, h.IPv6 = n4, n6
			if _, e := tx.Exec(`UPDATE hosts SET ipv4=?, ipv6=?, changed_at=?, seen_at=?, updates=updates+1 WHERE name=?`,
				n4, n6, now, now, name); e != nil {
				return e
			}
			if e := s.bump(tx); e != nil {
				return e
			}
			if e := s.count(tx, "changes"); e != nil {
				return e
			}
		} else if _, e := tx.Exec(`UPDATE hosts SET seen_at=?, updates=updates+1 WHERE name=?`, now, name); e != nil {
			return e
		}
		return s.count(tx, "updates")
	})
	return
}

// CheckToken reports whether token is the current token for name.
func (s *Store) CheckToken(name, token string) bool {
	var hash string
	if err := s.db.QueryRow(`SELECT token_hash FROM hosts WHERE name=?`, name).Scan(&hash); err != nil {
		return false
	}
	return tokenOK(hash, token)
}

// Rotate replaces the token and returns the new one.
func (s *Store) Rotate(name string) (string, error) {
	token := newToken()
	res, err := s.db.Exec(`UPDATE hosts SET token_hash=? WHERE name=?`, hashToken(token), name)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrNotFound
	}
	return token, nil
}

func (s *Store) Delete(name string) error {
	return s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM hosts WHERE name=?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.bump(tx)
	})
}

// Block removes a host if present and stops the name being registered again.
func (s *Store) Block(name string) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blocked(name,created_at) VALUES(?,?)`, name, s.now().Unix()); err != nil {
			return err
		}
		res, err := tx.Exec(`DELETE FROM hosts WHERE name=?`, name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return s.bump(tx)
		}
		return nil
	})
}

func (s *Store) Unblock(name string) error {
	_, err := s.db.Exec(`DELETE FROM blocked WHERE name=?`, name)
	return err
}

// Expire deletes hosts not updated (or, if never updated, not created) since
// cutoff and returns their names.
func (s *Store) Expire(cutoff time.Time) (names []string, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		rows, e := tx.Query(`SELECT name FROM hosts WHERE max(seen_at, created_at) < ?`, cutoff.Unix())
		if e != nil {
			return e
		}
		for rows.Next() {
			var n string
			if e := rows.Scan(&n); e != nil {
				rows.Close()
				return e
			}
			names = append(names, n)
		}
		rows.Close()
		if len(names) == 0 {
			return rows.Err()
		}
		if _, e := tx.Exec(`DELETE FROM hosts WHERE max(seen_at, created_at) < ?`, cutoff.Unix()); e != nil {
			return e
		}
		if _, e := tx.Exec(`DELETE FROM stats WHERE hour < ?`, s.now().Unix()-90*86400); e != nil {
			return e
		}
		return s.bump(tx)
	})
	return
}

const hostCols = `name, owner_nick, owner_account, owner_mask, owner_key, ipv4, ipv6, created_at, changed_at, seen_at, updates`

type scanner interface{ Scan(...any) error }

func scanHost(r scanner) (Host, error) {
	var h Host
	err := r.Scan(&h.Name, &h.OwnerNick, &h.OwnerAccount, &h.OwnerMask, &h.OwnerKey, &h.IPv4, &h.IPv6,
		&h.Created, &h.Changed, &h.Seen, &h.Updates)
	return h, err
}

func (s *Store) Get(name string) (Host, error) {
	h, err := scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return h, ErrNotFound
	}
	return h, err
}

func (s *Store) query(q string, args ...any) ([]Host, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ByOwner lists the hosts counted against an owner key.
func (s *Store) ByOwner(ownerKey string) ([]Host, error) {
	return s.query(`SELECT `+hostCols+` FROM hosts WHERE owner_key=? ORDER BY name`, ownerKey)
}

// All lists every host; Published only those with an address.
func (s *Store) All() ([]Host, error) {
	return s.query(`SELECT ` + hostCols + ` FROM hosts ORDER BY name`)
}

func (s *Store) Published() ([]Host, error) {
	return s.query(`SELECT ` + hostCols + ` FROM hosts WHERE ipv4<>'' OR ipv6<>'' ORDER BY name`)
}

// ---- stats --------------------------------------------------------------

type HourStat struct {
	Hour          int64 `json:"hour"`
	Updates       int64 `json:"checkins"`
	Changes       int64 `json:"changes"`
	Registrations int64 `json:"registrations"`
}

type Stats struct {
	Hosts, Live, WithV4, WithV6, Active24h int64
	Updates24h, Changes24h, Reg24h         int64
	Serial                                 uint32
	LastChange                             int64
	Hours                                  []HourStat // oldest first, one per hour, gaps filled
}

func (s *Store) Stats(hours int) (Stats, error) {
	var st Stats
	now := s.now().Unix()
	err := s.db.QueryRow(`SELECT count(*),
		COALESCE(sum(ipv4<>'' OR ipv6<>''),0), COALESCE(sum(ipv4<>''),0), COALESCE(sum(ipv6<>''),0),
		COALESCE(sum(seen_at>?),0), COALESCE(max(changed_at),0) FROM hosts`, now-86400).
		Scan(&st.Hosts, &st.Live, &st.WithV4, &st.WithV6, &st.Active24h, &st.LastChange)
	if err != nil {
		return st, err
	}
	if st.Serial, err = s.Serial(); err != nil {
		return st, err
	}
	end := now / 3600 * 3600
	start := end - int64(hours-1)*3600
	byHour := map[int64]HourStat{}
	rows, err := s.db.Query(`SELECT hour, updates, changes, registrations FROM stats WHERE hour>=?`, start)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var h HourStat
		if err := rows.Scan(&h.Hour, &h.Updates, &h.Changes, &h.Registrations); err != nil {
			return st, err
		}
		byHour[h.Hour] = h
	}
	for t := start; t <= end; t += 3600 {
		h := byHour[t]
		h.Hour = t
		st.Hours = append(st.Hours, h)
		if t > end-24*3600 {
			st.Updates24h += h.Updates
			st.Changes24h += h.Changes
			st.Reg24h += h.Registrations
		}
	}
	return st, rows.Err()
}
