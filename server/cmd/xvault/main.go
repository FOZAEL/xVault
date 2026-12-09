// SPDX-License-Identifier: AGPL-3.0-only

// Command xvault runs the xVault server and its operator CLI.
//
//	xvault server                 run the API (default)
//	xvault status  [-addr URL]    print seal status
//	xvault unseal  [-addr URL]    enter one unseal share (read from the terminal)
//	xvault healthcheck            exit 0 if the local API answers (for Docker)
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/FOZAEL/xVault/server/internal/api"
	"github.com/FOZAEL/xVault/server/internal/seal"
	"github.com/FOZAEL/xVault/server/internal/store"
	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

var version = "dev"

func main() {
	cmd := "server"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "server":
		err = runServer()
	case "status":
		err = runStatus(args)
	case "unseal":
		err = runUnseal(args)
	case "healthcheck":
		err = runHealthcheck()
	case "version":
		fmt.Println(version)
	default:
		err = fmt.Errorf("unknown command %q (server, status, unseal, healthcheck, version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string) bool {
	v := strings.ToLower(os.Getenv(k))
	return v == "1" || v == "true" || v == "yes"
}

func runServer() error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	dbURL := os.Getenv("XVAULT_DATABASE_URL")
	if dbURL == "" {
		return errors.New("XVAULT_DATABASE_URL is required")
	}
	listen := env("XVAULT_LISTEN", ":8080")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var st *store.Store
	var err error
	for i := 0; i < 30; i++ { // wait for the database on first boot
		st, err = store.Open(ctx, dbURL)
		if err == nil {
			break
		}
		log.Warn("database not ready", "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	sm := seal.NewManager(st)
	if err := sm.Load(ctx); err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	setupToken := os.Getenv("XVAULT_SETUP_TOKEN")
	if setupToken == "" {
		setupToken = vcrypto.B64().EncodeToString(vcrypto.RandomBytes(18))
	}
	stStatus := sm.Status()
	users, _ := st.CountUsers(ctx)
	if !stStatus.Initialized || users == 0 {
		// Printed to stderr (not the JSON log) so it is easy to find with `docker logs`.
		fmt.Fprintf(os.Stderr, "\n  xVault setup token: %s\n  Use it on the setup screen to initialize the server and create the owner account.\n\n", setupToken)
	}

	apiSrv := api.New(api.Config{
		SignupOpen: envBool("XVAULT_SIGNUP_OPEN"),
		TrustProxy: envBool("XVAULT_TRUST_PROXY"),
		SetupToken: setupToken,
		Version:    version,
		DataDir:    env("XVAULT_DATA_DIR", "/data"),
	}, st, sm, log)
	srv := &http.Server{
		Addr:              listen,
		Handler:           apiSrv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				st.PurgeExpiredSessions(ctx)
				apiSrv.RunPurge()
			}
		}
	}()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("xVault listening", "addr", listen, "version", version, "initialized", stStatus.Initialized, "sealed", true)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sm.Seal(shCtx)
	return srv.Shutdown(shCtx)
}

func addrFlag(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	addr := fs.String("addr", env("XVAULT_ADDR", "http://127.0.0.1:8080"), "server URL")
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	return strings.TrimRight(*addr, "/"), nil
}

func getStatus(addr string) (*seal.Status, error) {
	resp, err := http.Get(addr + "/sys/seal-status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var st seal.Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func printStatus(st *seal.Status) {
	state := "unsealed"
	if !st.Initialized {
		state = "not initialized"
	} else if st.Sealed {
		state = fmt.Sprintf("sealed (%d of %d shares entered)", st.Progress, st.Threshold)
	}
	fmt.Println("xVault:", state)
}

func runStatus(args []string) error {
	addr, err := addrFlag("status", args)
	if err != nil {
		return err
	}
	st, err := getStatus(addr)
	if err != nil {
		return err
	}
	printStatus(st)
	return nil
}

func runUnseal(args []string) error {
	addr, err := addrFlag("unseal", args)
	if err != nil {
		return err
	}
	st, err := getStatus(addr)
	if err != nil {
		return err
	}
	if !st.Sealed || st.UnsealKey == nil {
		printStatus(st)
		return nil
	}
	fmt.Fprint(os.Stderr, "Unseal share (input hidden): ")
	var line []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		line, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		line, err = bufio.NewReader(os.Stdin).ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		return err
	}
	share, err := seal.ParseShare(string(line))
	vcrypto.Wipe(line)
	if err != nil {
		return err
	}
	pk, err := vcrypto.B64().DecodeString(st.UnsealKey.PublicKey)
	if err != nil {
		return err
	}
	envl, err := vcrypto.SealTo(pk, share, "unseal", "unseal:"+st.UnsealKey.ID, nil)
	vcrypto.Wipe(share)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"key_id": st.UnsealKey.ID, "share": envl})
	resp, err := http.Post(addr+"/sys/unseal", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return fmt.Errorf("server refused the share: %s", e.Error)
	}
	var out seal.Status
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	printStatus(&out)
	return nil
}

func runHealthcheck() error {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1" + env("XVAULT_LISTEN", ":8080") + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
