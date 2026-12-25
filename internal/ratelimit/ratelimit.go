package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	failures    int
	firstFailAt time.Time
	lockedUntil time.Time
}

// Limiter 对登录及 2FA 接口实施防爆破限流。
type Limiter struct {
	mu       sync.Mutex
	entries  map[string]*entry
	maxFails int
	window   time.Duration
	lockout  time.Duration
}

func New(maxFails int, window, lockout time.Duration) *Limiter {
	return &Limiter{
		entries:  make(map[string]*entry),
		maxFails: maxFails,
		window:   window,
		lockout:  lockout,
	}
}

// Allow 返回是否允许继续尝试及剩余锁定秒数。
func (l *Limiter) Allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	e, ok := l.entries[key]
	if !ok {
		return true, 0
	}
	if !e.lockedUntil.IsZero() && now.Before(e.lockedUntil) {
		return false, int(e.lockedUntil.Sub(now).Seconds()) + 1
	}
	if now.Sub(e.firstFailAt) > l.window {
		delete(l.entries, key)
		return true, 0
	}
	return true, 0
}

// RecordFailure 记录一次失败并在达到阈值后触发锁定。
func (l *Limiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	e, ok := l.entries[key]
	if !ok || now.Sub(e.firstFailAt) > l.window {
		e = &entry{failures: 1, firstFailAt: now}
		l.entries[key] = e
	} else {
		e.failures++
	}
	if e.failures >= l.maxFails {
		e.lockedUntil = now.Add(l.lockout)
	}
}

// Reset 登录成功后清理失败计数。
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}
