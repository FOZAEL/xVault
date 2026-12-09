// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// The breach check goes through the server so the web vault's CSP stays
// 'self' and Have I Been Pwned sees the server, not each browser. Clients send
// only the first 5 hex characters of a SHA-1 hash (k-anonymity) and match the
// rest themselves; responses are padded so their size says nothing either.

var pwnedPrefixRE = regexp.MustCompile(`^[0-9A-F]{5}$`)

const pwnedURL = "https://api.pwnedpasswords.com/range/"

type pwnedCache struct {
	mu   sync.Mutex
	body map[string][]byte
	at   map[string]time.Time
}

var pwned = &pwnedCache{body: map[string][]byte{}, at: map[string]time.Time{}}

var pwnedClient = &http.Client{Timeout: 10 * time.Second}

func (s *Server) pwnedRange(w http.ResponseWriter, r *http.Request) {
	prefix := r.PathValue("prefix")
	if !pwnedPrefixRE.MatchString(prefix) {
		writeErr(w, http.StatusBadRequest, "bad_request", "prefix must be 5 uppercase hex characters")
		return
	}
	pwned.mu.Lock()
	if b, ok := pwned.body[prefix]; ok && time.Since(pwned.at[prefix]) < time.Hour {
		pwned.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(b)
		return
	}
	pwned.mu.Unlock()

	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, pwnedURL+prefix, nil)
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "xVault-self-hosted")
	res, err := pwnedClient.Do(req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "pwned_unreachable", "could not reach Have I Been Pwned from the server")
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		writeErr(w, http.StatusBadGateway, "pwned_error", "Have I Been Pwned answered "+res.Status)
		return
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "pwned_error", "could not read the breach list")
		return
	}
	pwned.mu.Lock()
	if len(pwned.body) > 4096 { // bounded cache
		pwned.body, pwned.at = map[string][]byte{}, map[string]time.Time{}
	}
	pwned.body[prefix], pwned.at[prefix] = b, time.Now()
	pwned.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(b)
}
