package auth

import (
	"sync"
	"time"
)

// Limiter counts failures per key in a sliding window. A key that reached
// Max failures within Window is blocked until the oldest failure ages out.
type Limiter struct {
	Max    int
	Window time.Duration
	Now    func() time.Time

	mu       sync.Mutex
	failures map[string][]time.Time
	lastGC   time.Time
}

// NewLimiter returns a limiter allowing max failures per window.
func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{Max: max, Window: window, Now: time.Now, failures: map[string][]time.Time{}}
}

// Allow reports whether key may try again, and if not, how long to wait.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	l.gc(now)
	f := l.prune(key, now)
	if len(f) < l.Max {
		return true, 0
	}
	return false, f[0].Add(l.Window).Sub(now)
}

// Take checks key and, if allowed, records an attempt at once (counted as a
// failure until Forgive). Unlike Allow followed by Fail, parallel requests
// cannot all pass before the first failure is recorded.
func (l *Limiter) Take(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	l.gc(now)
	f := l.prune(key, now)
	if len(f) >= l.Max {
		return false, f[0].Add(l.Window).Sub(now)
	}
	l.failures[key] = append(f, now)
	return true, 0
}

// Forgive takes back the most recent attempt of key (it succeeded, or it was
// not tried after all).
func (l *Limiter) Forgive(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.failures[key]
	if len(f) <= 1 {
		delete(l.failures, key)
		return
	}
	l.failures[key] = f[:len(f)-1]
}

// Fail records a failure for key.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	l.failures[key] = append(l.prune(key, now), now)
}

// Reset forgets the failures of key (after a successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, key)
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	f := l.failures[key]
	i := 0
	for i < len(f) && now.Sub(f[i]) >= l.Window {
		i++
	}
	if i == len(f) {
		delete(l.failures, key)
		return nil
	}
	f = f[i:]
	l.failures[key] = f
	return f
}

// gc drops stale keys at most once per window so the map cannot grow
// without bound under a spray of distinct keys.
func (l *Limiter) gc(now time.Time) {
	if now.Sub(l.lastGC) < l.Window {
		return
	}
	l.lastGC = now
	for k := range l.failures {
		l.prune(k, now)
	}
}
