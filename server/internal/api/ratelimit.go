// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"sync"
	"time"
)

// limiter is a fixed-window, in-memory rate limiter keyed by bucket|ip.
type limiter struct {
	mu      sync.Mutex
	windows map[string]*window
	last    time.Time
}

type window struct {
	start time.Time
	count int
}

func newLimiter() *limiter { return &limiter{windows: map[string]*window{}} }

func (l *limiter) allow(key string, perMinute int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) > time.Minute {
		for k, w := range l.windows {
			if now.Sub(w.start) > time.Minute {
				delete(l.windows, k)
			}
		}
		l.last = now
	}
	w, ok := l.windows[key]
	if !ok || now.Sub(w.start) > time.Minute {
		l.windows[key] = &window{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= perMinute
}
