package middleware

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/vbskycn/myssh-sync/internal/crypto"
	"github.com/vbskycn/myssh-sync/internal/db"
)

type ctxKey string

const (
	ClaimsContextKey ctxKey = "auth_claims"
	SessionCookie           = "myssh_session"
)

type Auth struct {
	mu         sync.RWMutex
	secret     []byte
	database   *db.DB
	trustProxy bool
}

func NewAuth(secret []byte, database *db.DB, trustProxy bool) *Auth {
	return &Auth{
		secret:     secret,
		database:   database,
		trustProxy: trustProxy,
	}
}

func (a *Auth) UpdateSecret(newSecret []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.secret = append([]byte(nil), newSecret...)
}

func (a *Auth) Secret() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]byte(nil), a.secret...)
}

func (a *Auth) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token == "" {
			writeUnauthorized(w, "未提供身份凭证，请先登录")
			return
		}
		claims, err := crypto.VerifyJWT(a.Secret(), token)
		if err != nil {
			writeUnauthorized(w, "登录凭证无效或已过期")
			return
		}

		// 实时核验账号状态与设备吊销状态，确保后台禁用/踢下线立即生效
		u, err := a.database.GetUserByID(claims.UserID)
		if err != nil || u.Status != "active" {
			writeUnauthorized(w, "账号已被禁用或不存在")
			return
		}
		if claims.DeviceID != "" && a.database.IsDeviceRevoked(claims.UserID, claims.DeviceID) {
			writeUnauthorized(w, "当前设备会话已被吊销，请重新登录")
			return
		}
		claims.Role = u.Role
		claims.Username = u.Username

		ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
		next(w, r.WithContext(ctx))
	}
}

func (a *Auth) RequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return a.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		claims := ClaimsFromContext(r.Context())
		if claims == nil || claims.Role != "admin" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "需要管理员权限"})
			return
		}
		next(w, r)
	})
}

func ClaimsFromContext(ctx context.Context) *crypto.TokenClaims {
	if v := ctx.Value(ClaimsContextKey); v != nil {
		if c, ok := v.(*crypto.TokenClaims); ok {
			return c
		}
	}
	return nil
}

func extractToken(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	if cookie, err := r.Cookie(SessionCookie); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return strings.TrimSpace(cookie.Value)
	}
	return ""
}

// IsHTTPS 依据真实连接或受信任反代头判断请求是否为 HTTPS，实现内网 HTTP 与公网 HTTPS 双兼容。
func (a *Auth) IsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if a.trustProxy {
		proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")))
		if proto == "https" {
			return true
		}
	}
	return false
}

func (a *Auth) ClientIP(r *http.Request) string {
	if a.trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[0]); ip != "" {
				return ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func writeUnauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
