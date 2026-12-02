package auth

import (
	"sync"
	"testing"
	"time"
)

// Take counts an attempt before the check, so parallel attempts cannot all pass; Forgive takes
// back a successful one.
func TestTakeAndForgive(t *testing.T) {
	l := NewLimiter(3, time.Minute)
	var ok int
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if allowed, _ := l.Take("k"); allowed {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 3 {
		t.Fatalf("%d parallel attempts passed a limit of 3", ok)
	}
	l.Forgive("k")
	if allowed, _ := l.Take("k"); !allowed {
		t.Fatal("a forgiven attempt still counted")
	}
}
