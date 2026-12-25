package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/vbskycn/myssh-sync/internal/crypto"
)

type captchaEntry struct {
	answer    string
	expiresAt time.Time
}

// CaptchaStore 提供零外部依赖的轻量 SVG 算术验证码，防脚本批量注册。
type CaptchaStore struct {
	mu    sync.Mutex
	items map[string]captchaEntry
}

func NewCaptchaStore() *CaptchaStore {
	return &CaptchaStore{
		items: make(map[string]captchaEntry),
	}
}

func randInt(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

// Generate 生成一道带轻微视觉干扰线的 SVG 算术题并返回 (id, svgDataURL, ttlSec)。
func (s *CaptchaStore) Generate() (string, string, int, error) {
	id, err := crypto.RandomHex(16)
	if err != nil {
		return "", "", 0, err
	}

	op := randInt(0, 1) // 0: +, 1: -
	var a, b, ans int
	var expr string
	if op == 0 {
		a = randInt(4, 38)
		b = randInt(2, 19)
		ans = a + b
		expr = fmt.Sprintf("%d + %d = ?", a, b)
	} else {
		a = randInt(15, 49)
		b = randInt(2, 14)
		ans = a - b
		expr = fmt.Sprintf("%d - %d = ?", a, b)
	}

	svg := buildCaptchaSVG(expr)
	dataURL := "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))

	now := time.Now()
	s.mu.Lock()
	// 顺便清理过期项，防止内存无限增长
	if len(s.items) > 1000 {
		for k, v := range s.items {
			if now.After(v.expiresAt) {
				delete(s.items, k)
			}
		}
	}
	if len(s.items) > 5000 {
		s.items = make(map[string]captchaEntry)
	}
	s.items[id] = captchaEntry{
		answer:    fmt.Sprintf("%d", ans),
		expiresAt: now.Add(5 * time.Minute),
	}
	s.mu.Unlock()

	return id, dataURL, 300, nil
}

// Verify 一次性核验验证码答案，核验后立即销毁防重放。
func (s *CaptchaStore) Verify(id, answer string) bool {
	id = strings.TrimSpace(id)
	answer = strings.TrimSpace(answer)
	if id == "" || answer == "" {
		return false
	}

	s.mu.Lock()
	entry, ok := s.items[id]
	if ok {
		delete(s.items, id)
	}
	s.mu.Unlock()

	if !ok || time.Now().After(entry.expiresAt) {
		return false
	}
	return entry.answer == answer
}

func buildCaptchaSVG(expr string) string {
	l1x1, l1y1, l1x2, l1y2 := randInt(4, 24), randInt(6, 36), randInt(110, 144), randInt(6, 36)
	l2x1, l2y1, l2x2, l2y2 := randInt(8, 36), randInt(4, 38), randInt(100, 142), randInt(4, 38)
	rot := randInt(-4, 4)
	dy := randInt(-2, 2)
	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" width="148" height="42" viewBox="0 0 148 42">`+
			`<rect width="148" height="42" rx="8" fill="#eef4fc"/>`+
			`<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#93b4e0" stroke-width="1.3" stroke-linecap="round"/>`+
			`<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="#b5cae8" stroke-width="1.1" stroke-dasharray="4 3"/>`+
			`<circle cx="%d" cy="%d" r="2.2" fill="#9eb8dc"/>`+
			`<circle cx="%d" cy="%d" r="1.8" fill="#9eb8dc"/>`+
			`<text x="74" y="%d" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="19" font-weight="700" letter-spacing="1.5" fill="#13428c" transform="rotate(%d 74 21)">%s</text>`+
			`</svg>`,
		l1x1, l1y1, l1x2, l1y2,
		l2x1, l2y1, l2x2, l2y2,
		randInt(16, 132), randInt(8, 34),
		randInt(16, 132), randInt(8, 34),
		27+dy, rot, expr,
	)
}
