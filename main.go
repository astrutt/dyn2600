// dyn2600 is a small public dynamic-DNS service: an IRC bot hands out
// hostnames, an HTTP endpoint takes dyndns2 updates, and a built-in hidden
// primary feeds the zone to secondary nameservers (Hurricane Electric).
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

var version = "dev"

const usage = `usage: dyn2600 [-config FILE] COMMAND

  serve            run the service (default)
  list             show every hostname
  add NAME         register NAME by hand and print its token
  token NAME       replace NAME's token and print the new one
  del NAME         delete NAME
  block NAME       delete NAME and stop it being registered again
  unblock NAME     allow NAME again
  keygen           print a fresh TSIG secret
  version
`

func main() {
	cfgPath := flag.String("config", "/etc/dyn2600/config.toml", "configuration file")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd == "" {
		cmd = "serve"
	}
	switch cmd {
	case "keygen":
		b := make([]byte, 32)
		rand.Read(b)
		fmt.Println(base64.StdEncoding.EncodeToString(b))
		return
	case "version":
		fmt.Println("dyn2600", version)
		return
	}

	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(filepath.Join(cfg.DataDir, "dyn2600.db"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer store.Close()

	if cmd == "serve" {
		if err := serve(cfg, store); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := cli(cfg, store, cmd, flag.Arg(1)); err != nil {
		fmt.Fprintln(os.Stderr, "dyn2600:", err)
		os.Exit(1)
	}
}

func cli(cfg *Config, store *Store, cmd, arg string) error {
	zone := strings.TrimSuffix(cfg.Zone.Name, ".")
	if cmd == "list" {
		hosts, err := store.All()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tIPV4\tIPV6\tOWNER\tMASK\tLAST UPDATE\tUPDATES")
		for _, h := range hosts {
			owner := h.OwnerNick
			if h.OwnerAccount != "" {
				owner += " (" + h.OwnerAccount + ")"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", h.Name, h.IPv4, h.IPv6, owner, h.OwnerMask, when(h.Seen), h.Updates)
		}
		return w.Flush()
	}
	name, ok := normalizeHost(arg, cfg.Zone.Name)
	if !ok {
		return fmt.Errorf("%q is not a valid name (3-32 letters, digits, hyphens)\n\n%s", arg, usage)
	}
	switch cmd {
	case "add":
		token, err := store.Register(name, "cli", "", "", "cli", 0)
		if err != nil {
			return err
		}
		fmt.Printf("%s.%s\ntoken: %s\n", name, zone, token)
	case "token":
		token, err := store.Rotate(name)
		if err != nil {
			return err
		}
		fmt.Printf("%s.%s\ntoken: %s\n", name, zone, token)
	case "del":
		return store.Delete(name)
	case "block":
		return store.Block(name)
	case "unblock":
		return store.Unblock(name)
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
	return nil
}

func serve(cfg *Config, store *Store) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	d, err := NewDNSServer(cfg, store)
	if err != nil {
		return err
	}
	if err := d.Start(); err != nil {
		return err
	}
	defer d.Shutdown()
	go d.NotifyLoop(ctx.Done())

	// reserved: only an IRC admin may register these. locked: not even an
	// admin, because the zone's own records already use the name.
	reserved, locked := map[string]bool{}, map[string]bool{}
	for _, list := range [][]string{defaultReserved, cfg.Zone.Reserved, d.StaticLabels()} {
		for _, n := range list {
			reserved[strings.ToLower(n)] = true
		}
	}
	for _, n := range d.StaticLabels() {
		locked[strings.ToLower(n)] = true
	}

	h, err := NewHTTPServer(cfg, store, d)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: cfg.HTTP.Listen, Handler: h.Handler(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	httpErr := make(chan error, 1)
	go func() { httpErr <- srv.ListenAndServe() }()
	log.Printf("http: listening on %s", cfg.HTTP.Listen)

	if cfg.IRC.Enabled {
		go NewBot(cfg, store, reserved, locked).Run(ctx)
	} else {
		log.Printf("irc: disabled; register names with: dyn2600 add NAME")
	}

	// Janitor: release names nobody has updated in expire_days.
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if cfg.Limits.ExpireDays > 0 {
				cutoff := time.Now().Add(-time.Duration(cfg.Limits.ExpireDays) * 24 * time.Hour)
				if names, err := store.Expire(cutoff); err != nil {
					log.Printf("expire: %v", err)
				} else if len(names) > 0 {
					log.Printf("expire: released %s", strings.Join(names, ", "))
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	select {
	case err := <-httpErr:
		return fmt.Errorf("http: %w", err)
	case <-ctx.Done():
	}
	log.Printf("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
