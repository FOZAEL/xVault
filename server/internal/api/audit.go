// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FOZAEL/xVault/server/internal/store"
)

// Event kinds written to the activity log.
const (
	evLogin           = "login"
	evLoginFailed     = "login_failed"
	evLoginFailBurst  = "login_failed_repeatedly"
	evNewDevice       = "new_device"
	evRecovery        = "recovery_used"
	evPasswordChanged = "password_changed"
	evUnsealed        = "unsealed"
	evUnsealFailed    = "unseal_share_rejected"
	evSealed          = "sealed"
	evInitialized     = "initialized"
	evPasskeyAdded    = "passkey_added"
	evPasskeyRemoved  = "passkey_removed"
	evPasskeyLogin    = "passkey_login"
	evBackupFailed    = "backup_failed"
	evBackupDownload  = "backup_downloaded"
	evMemberAdded     = "member_added"
	evWorkspaceDelete = "workspace_deleted"
	evAlertTest       = "alert_test"
	evRestored        = "backup_restored"
	evRestoreFailed   = "backup_restore_failed"
	evSendCreated     = "send_created"
	evSendOpened      = "send_opened"
)

// DefaultAlertEvents raise an alert unless XVAULT_ALERT_EVENTS says otherwise.
var DefaultAlertEvents = []string{evNewDevice, evLoginFailBurst, evRecovery, evPasswordChanged, evUnsealed, evSealed,
	evPasskeyAdded, evBackupFailed, evBackupDownload, evRestored, evRestoreFailed, evAlertTest}

var eventText = map[string]string{
	evLogin:           "Signed in",
	evLoginFailed:     "Wrong master password",
	evLoginFailBurst:  "Several wrong master passwords in a row",
	evNewDevice:       "Signed in from a new device",
	evRecovery:        "Recovery words used",
	evPasswordChanged: "Master password changed",
	evUnsealed:        "Server unsealed",
	evUnsealFailed:    "Unseal share rejected",
	evSealed:          "Server sealed",
	evInitialized:     "Server initialized",
	evPasskeyAdded:    "Passkey added",
	evPasskeyRemoved:  "Passkey removed",
	evPasskeyLogin:    "Unlocked with a passkey",
	evBackupFailed:    "Backup failed",
	evBackupDownload:  "Backup downloaded",
	evMemberAdded:     "Member added to a workspace",
	evWorkspaceDelete: "Workspace deleted",
	evAlertTest:       "Test alert",
	evRestored:        "Backup restored",
	evRestoreFailed:   "Backup restore failed",
	evSendCreated:     "Send link created",
	evSendOpened:      "Send link opened",
}

var deviceIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// deviceLabel is a short human label like "Web · Chrome on Windows".
func deviceLabel(r *http.Request) string {
	client := map[string]string{"web": "Web", "extension": "Extension", "cli": "CLI"}[r.Header.Get("X-XVault-Client")]
	ua := r.UserAgent()
	browser := ""
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "OPR/"):
		browser = "Opera"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Chrome/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	os := ""
	switch {
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "iPhone"), strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Mac OS X"):
		os = "macOS"
	case strings.Contains(ua, "CrOS"):
		os = "ChromeOS"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	parts := []string{}
	if client != "" {
		parts = append(parts, client)
	}
	switch {
	case browser != "" && os != "":
		parts = append(parts, browser+" on "+os)
	case browser != "" || os != "":
		parts = append(parts, browser+os)
	}
	if len(parts) == 0 {
		return "Unknown device"
	}
	return strings.Join(parts, " · ")
}

// audit writes an entry and raises an alert when its kind is configured to.
// It never fails the request: a log error is logged and the request goes on.
func (s *Server) audit(r *http.Request, userID, kind, detail string) {
	e := &store.AuditEvent{Kind: kind, IP: s.clientIP(r), Device: deviceLabel(r), Detail: detail}
	if userID != "" {
		e.UserID = &userID
	}
	if err := s.store.AppendAudit(context.WithoutCancel(r.Context()), e); err != nil {
		s.log.Error("audit write failed", "kind", kind, "err", err)
	}
	s.alert(e)
}

// --- devices and failed sign-ins -------------------------------------------------

// seeDevice records the device a sign-in came from and logs new_device when it
// is new for an account that had signed in before.
func (s *Server) seeDevice(r *http.Request, userID string) {
	id := r.Header.Get("X-XVault-Device")
	if !deviceIDRE.MatchString(id) {
		id = "ua:" + r.UserAgent() // old clients: the browser is the device
	}
	keys, err := s.seal.Keys()
	if err != nil {
		return
	}
	label := deviceLabel(r)
	ctx := context.WithoutCancel(r.Context())
	before, _ := s.store.CountDevices(ctx, userID)
	isNew, err := s.store.SeeDevice(ctx, userID, keys.SessionHash("device|"+userID+"|"+id), label)
	if err != nil {
		s.log.Error("device record failed", "err", err)
		return
	}
	if isNew && before > 0 {
		s.audit(r, userID, evNewDevice, "")
	}
}

type failCounter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

var failures = &failCounter{hits: map[string][]time.Time{}}

// failedLogin counts wrong master passwords per account; the 5th within 15
// minutes raises login_failed_repeatedly (once per burst).
func (s *Server) failedLogin(r *http.Request, userID string) {
	s.audit(r, userID, evLoginFailed, "")
	failures.mu.Lock()
	now := time.Now()
	recent := []time.Time{}
	for _, t := range failures.hits[userID] {
		if now.Sub(t) < 15*time.Minute {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	failures.hits[userID] = recent
	n := len(recent)
	failures.mu.Unlock()
	if n == 5 {
		s.audit(r, userID, evLoginFailBurst, "5 wrong master passwords in 15 minutes")
	}
}

// --- alerts ---------------------------------------------------------------------

var alertClient = &http.Client{Timeout: 10 * time.Second}

func (s *Server) alertsOn(kind string) bool {
	if s.cfg.AlertWebhook == "" && s.cfg.AlertNtfy == "" {
		return false
	}
	for _, k := range s.cfg.AlertEvents {
		if k == kind || k == "all" {
			return true
		}
	}
	return false
}

// alert sends the event to the webhook and/or ntfy, in the background. It
// carries what happened, when, from where; never vault data or emails.
func (s *Server) alert(e *store.AuditEvent) {
	if !s.alertsOn(e.Kind) {
		return
	}
	text := eventText[e.Kind]
	if text == "" {
		text = e.Kind
	}
	host := s.cfg.PublicName
	if host == "" {
		host = "xVault"
	}
	body := fmt.Sprintf("%s on %s\n%s UTC", text, host, e.At.UTC().Format("2006-01-02 15:04:05"))
	if e.Device != "" && e.Device != "Unknown device" {
		body += "\nDevice: " + e.Device
	}
	if e.IP != "" {
		body += "\nIP: " + e.IP
	}
	if e.Detail != "" {
		body += "\n" + e.Detail
	}
	go func() {
		if s.cfg.AlertNtfy != "" {
			req, _ := http.NewRequest(http.MethodPost, s.cfg.AlertNtfy, strings.NewReader(body))
			req.Header.Set("Title", "xVault: "+text)
			req.Header.Set("Tags", "lock")
			if e.Kind == evLoginFailBurst || e.Kind == evRecovery || e.Kind == evBackupFailed {
				req.Header.Set("Priority", "high")
			}
			if s.cfg.AlertNtfyToken != "" {
				req.Header.Set("Authorization", "Bearer "+s.cfg.AlertNtfyToken)
			}
			s.sendAlert(req)
		}
		if s.cfg.AlertWebhook != "" {
			payload, _ := json.Marshal(map[string]any{
				"event": e.Kind, "text": text, "message": body, "at": e.At.UTC(), "ip": e.IP, "device": e.Device, "server": host,
				"content": "**xVault**: " + strings.ReplaceAll(body, "\n", " · "), // Discord
			})
			req, _ := http.NewRequest(http.MethodPost, s.cfg.AlertWebhook, bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			s.sendAlert(req)
		}
	}()
}

func (s *Server) sendAlert(req *http.Request) {
	req.Header.Set("User-Agent", "xVault-alerts")
	res, err := alertClient.Do(req)
	if err != nil {
		s.log.Warn("alert not delivered", "to", req.URL.Host, "err", err)
		return
	}
	res.Body.Close()
	if res.StatusCode >= 300 {
		s.log.Warn("alert not accepted", "to", req.URL.Host, "status", res.StatusCode)
	}
}

// --- API --------------------------------------------------------------------------

type auditOut struct {
	store.AuditEvent
	Text  string `json:"text"`
	Email string `json:"email,omitempty"`
}

// listAudit: everyone sees their own activity; the instance owner sees all of
// it, server events included, and whether the chain is intact.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	u, keys, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	filter := u.ID
	if u.IsOwner {
		filter = ""
	}
	evs, err := s.store.ListAudit(r.Context(), filter, before, 200)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	emails := map[string]string{}
	out := make([]auditOut, 0, len(evs))
	for _, e := range evs {
		o := auditOut{AuditEvent: e, Text: eventText[e.Kind]}
		if o.Text == "" {
			o.Text = e.Kind
		}
		if u.IsOwner && e.UserID != nil {
			if _, seen := emails[*e.UserID]; !seen {
				emails[*e.UserID] = ""
				if eu, err := s.store.UserByID(r.Context(), *e.UserID); err == nil {
					if em, err := keys.Unwrap(eu.EmailEnc, "users.email:"+eu.ID); err == nil {
						emails[*e.UserID] = string(em)
					}
				}
			}
			o.Email = emails[*e.UserID]
		}
		out = append(out, o)
	}
	resp := map[string]any{"events": out, "owner": u.IsOwner}
	if u.IsOwner {
		bad, n, err := s.store.VerifyAudit(r.Context())
		if err != nil {
			s.internal(w, r, err)
			return
		}
		resp["chain"] = map[string]any{"ok": bad == 0, "bad_id": bad, "entries": n}
		resp["alerts"] = map[string]any{"webhook": s.cfg.AlertWebhook != "", "ntfy": s.cfg.AlertNtfy != "", "events": s.cfg.AlertEvents}
	}
	writeJSON(w, http.StatusOK, resp)
}

// testAlert lets the owner check that alerts reach them.
func (s *Server) testAlert(w http.ResponseWriter, r *http.Request) {
	u, _, ok := s.loadUser(w, r, sessionFrom(r).UserID)
	if !ok {
		return
	}
	if !u.IsOwner {
		writeErr(w, http.StatusForbidden, "forbidden", "only the instance owner can send a test alert")
		return
	}
	if s.cfg.AlertWebhook == "" && s.cfg.AlertNtfy == "" {
		writeErr(w, http.StatusBadRequest, "no_alerts", "set XVAULT_ALERT_NTFY_URL or XVAULT_ALERT_WEBHOOK on the server first")
		return
	}
	s.audit(r, u.ID, evAlertTest, "")
	w.WriteHeader(http.StatusNoContent)
}
