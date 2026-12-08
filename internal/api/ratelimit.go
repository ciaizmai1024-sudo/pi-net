package api

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rateWindow struct {
	started time.Time
	count   int
}
type RateLimiter struct {
	mu         sync.Mutex
	windows    map[string]rateWindow
	limit      int
	duration   time.Duration
	maxClients int
	now        func() time.Time
}

func NewRateLimiter(limit int, duration time.Duration, maxClients int) *RateLimiter {
	if limit < 1 {
		limit = 1
	}
	if duration <= 0 {
		duration = time.Minute
	}
	if maxClients < 1 {
		maxClients = 1
	}
	return &RateLimiter{windows: make(map[string]rateWindow), limit: limit, duration: duration, maxClients: maxClients, now: time.Now}
}
func (l *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		now := l.now()
		l.mu.Lock()
		window, ok := l.windows[host]
		if !ok && len(l.windows) >= l.maxClients {
			for key, value := range l.windows {
				if now.Sub(value.started) >= l.duration {
					delete(l.windows, key)
				}
			}
			if len(l.windows) >= l.maxClients {
				var oldest string
				var oldestAt time.Time
				for key, value := range l.windows {
					if oldest == "" || value.started.Before(oldestAt) {
						oldest, oldestAt = key, value.started
					}
				}
				delete(l.windows, oldest)
			}
		}
		if !ok || now.Sub(window.started) >= l.duration {
			window = rateWindow{started: now}
		}
		if window.count >= l.limit {
			retry := int((l.duration - now.Sub(window.started)).Seconds())
			if retry < 1 {
				retry = 1
			}
			l.mu.Unlock()
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		window.count++
		l.windows[host] = window
		l.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}
