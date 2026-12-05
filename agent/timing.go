package main

import (
	"context"
	"sync"
	"time"
)

type timeKey struct{}
type timeline struct {
	mu    sync.Mutex
	start time.Time
	marks map[string]int64
}

func mark(ctx context.Context, key string) {
	if timer, ok := ctx.Value(timeKey{}).(*timeline); ok {
		timer.mu.Lock()
		defer timer.mu.Unlock()
		if _, ok := timer.marks[key]; !ok {
			timer.marks[key] = time.Since(timer.start).Milliseconds()
		}
	}
}
func (t *timeline) snapshot() map[string]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := make(map[string]int64, len(t.marks))
	for k, v := range t.marks {
		m[k] = v
	}
	return m
}
