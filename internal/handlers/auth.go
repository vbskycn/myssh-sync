package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vbskycn/myssh-sync/internal/crypto"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/middleware"
	"github.com/vbskycn/myssh-sync/internal/version"
)

type preloginRequest struct {
	Username string `json:"username"`
}

func (h *Handler) Prelogin(w http.ResponseWriter, r *http.Request) {
	var req preloginRequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" {
		writeError(w, http.StatusBadRequest, "用户名不能为空")
		return
	}

	u, err := h.db.GetUserByUsername(username)
	if err != nil {
		// 对不存在的账号返回确定性伪盐值，防止攻击者枚举用户名
		writeJSON(w, http.StatusOK, map[string]any{
			"kdf":            "pbkdf2-sha256",
			"kdf_iterations": crypto.DefaultKDFIterations,
			"client_salt":    crypto.FakeSaltForUsername(h.auth.Secret(), username),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"kdf":            "pbkdf2-sha256",
		"kdf_iterations": u.KDFIterations,
		"client_salt":    u.ClientSalt,
	})
}

type loginRequest struct {
	Username   string `json:"username"`
	AuthKey    string `json:"auth_key"`
	TOTPCode   string `json:"totp_code"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	Platform   string `json:"platform"`
	Scope      string `json:"scope"` // "sync" | "web"
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	ip := h.auth.ClientIP(r)
	if ok, waitSec := h.limiter.Allow("ip:" + ip); !ok {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("尝试次数过多，请 %d 秒后重试", waitSec))
		return
	}

	var req loginRequest
	if err := decodeJSON(w, r, 32*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	username := strings.TrimSpace(req.Username)
	authKey := strings.TrimSpace(req.AuthKey)
	if username == "" || authKey == "" {
		writeError(w, http.StatusBadRequest, "用户名与密码凭据不能为空")
		return
	}

	userLimitKey := "user:" + strings.ToLower(username)
	if ok, waitSec := h.limiter.Allow(userLimitKey); !ok {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("该账号登录失败次数过多，请 %d 秒后重试", waitSec))
		return
	}

	u, err := h.db.GetUserByUsername(username)
	if err != nil {
		h.limiter.RecordFailure("ip:" + ip)
		h.limiter.RecordFailure(userLimitKey)
		h.db.AddAuditLog("", username, "login_failed", username, ip, req.DeviceID, "user not found")
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	if u.Status != "active" {
		h.db.AddAuditLog(u.ID, u.Username, "login_blocked", u.Username, ip, req.DeviceID, "account disabled")
		writeError(w, http.StatusForbidden, "账号已被管理员禁用")
		return
	}

	if !crypto.VerifyAuthKey(authKey, u.AuthVerifierHash) {
		h.limiter.RecordFailure("ip:" + ip)
		h.limiter.RecordFailure(userLimitKey)
		h.db.AddAuditLog(u.ID, u.Username, "login_failed", u.Username, ip, req.DeviceID, "invalid password")
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	if u.TOTPEnabled {
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":         "请输入 6 位动态验证码（2FA）",
				"totp_required": true,
			})
			return
		}
		secret, decErr := crypto.DecryptSecret(h.auth.Secret(), u.TOTPSecretEnc)
		if decErr != nil || !crypto.VerifyTOTP(secret, req.TOTPCode, time.Now()) {
			h.limiter.RecordFailure("ip:" + ip)
			h.limiter.RecordFailure(userLimitKey)
			h.db.AddAuditLog(u.ID, u.Username, "login_2fa_failed", u.Username, ip, req.DeviceID, "invalid totp")
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "两步验证码错误或已过期",
				"totp_required": true,
			})
			return
		}
	}

	h.limiter.Reset("ip:" + ip)
	h.limiter.Reset(userLimitKey)

	h.issueSessionResponse(w, r, u, req.Scope, req.DeviceID, req.DeviceName, req.Platform, ip, "login_success", http.StatusOK)
}

// issueSessionResponse 在登录与自助注册成功后统一签发 JWT + Refresh Token 与会话 Cookie。
func (h *Handler) issueSessionResponse(
	w http.ResponseWriter,
	r *http.Request,
	u *db.User,
	scope string,
	deviceID string,
	deviceName string,
	platform string,
	ip string,
	auditAction string,
	statusCode int,
) {
	if scope != "web" {
		scope = "sync"
	}
	deviceID = strings.TrimSpace(deviceID)
	deviceName = strings.TrimSpace(deviceName)
	platform = strings.TrimSpace(platform)
	if scope == "sync" {
		if deviceID == "" {
			deviceID, _ = crypto.RandomHex(12)
		}
		if deviceName == "" {
			deviceName = "MySSH Desktop"
		}
		if platform == "" {
			platform = "Desktop"
		}
		if oldIDs, dupErr := h.db.RevokeDuplicateDevicesByName(u.ID, deviceID, deviceName, platform); dupErr == nil {
			for _, oldID := range oldIDs {
				h.hub.DisconnectDevice(u.ID, oldID)
			}
		}
		if err := h.db.UpsertDevice(u.ID, deviceID, deviceName, platform, ip); err != nil {
			h.log.Error("upsert device failed for %s: %v", u.Username, err)
		}
	}

	accessTTL := time.Duration(h.cfg.AccessTokenTTLHours) * time.Hour
	if accessTTL < 15*time.Minute {
		accessTTL = 2 * time.Hour
	}
	now := time.Now()
	claims := crypto.TokenClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		DeviceID: deviceID,
		Scope:    scope,
		IssuedAt: now.Unix(),
		Expires:  now.Add(accessTTL).Unix(),
	}
	accessToken, err := crypto.SignJWT(h.auth.Secret(), claims)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "签发访问令牌失败")
		return
	}

	refreshToken, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "签发刷新令牌失败")
		return
	}
	refreshTTL := time.Duration(h.cfg.RefreshTokenTTLDays) * 24 * time.Hour
	if refreshTTL < 24*time.Hour {
		refreshTTL = 30 * 24 * time.Hour
	}
	if err := h.db.CreateRefreshToken(u.ID, deviceID, refreshToken, r.UserAgent(), ip, refreshTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "保存会话失败")
		return
	}

	h.db.TouchUserLogin(u.ID)
	h.db.AddAuditLog(u.ID, u.Username, auditAction, scope, ip, deviceID, fmt.Sprintf("device=%s platform=%s", deviceName, platform))
	h.log.Info("用户认证成功: action=%s user=%s scope=%s device=%s ip=%s", auditAction, u.Username, scope, deviceName, ip)

	if scope == "web" {
		http.SetCookie(w, &http.Cookie{
			Name:     middleware.SessionCookie,
			Value:    accessToken,
			Path:     "/",
			HttpOnly: true,
			Secure:   h.auth.IsHTTPS(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(accessTTL.Seconds()),
		})
	}

	writeJSON(w, statusCode, map[string]any{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"expires_in":    int(accessTTL.Seconds()),
		"device_id":     deviceID,
		"user": map[string]any{
			"id":            u.ID,
			"username":      u.Username,
			"display_name":  u.DisplayName,
			"role":          u.Role,
			"totp_enabled":  u.TOTPEnabled,
			"quota_mb":      u.QuotaMB,
			"max_revisions": u.MaxRevisions,
		},
	})
}

var reservedUsernames = map[string]bool{
	"admin": true, "administrator": true, "root": true, "system": true,
	"support": true, "official": true, "myssh": true, "security": true,
	"webmaster": true, "postmaster": true, "noreply": true, "guest": true,
}

// PublicRegistrationPolicy 返回当前公开的注册开关与默认配额（供桌面端与 Web 注册页展示）。
func (h *Handler) PublicRegistrationPolicy(w http.ResponseWriter, r *http.Request) {
	p := h.db.GetRegistrationPolicy()
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":                  p.Mode,
		"require_captcha":       p.RequireCaptcha,
		"default_quota_mb":      p.DefaultQuotaMB,
		"default_max_revisions": p.DefaultMaxRevisions,
		"kdf":                   "pbkdf2-sha256",
		"kdf_iterations":        crypto.DefaultKDFIterations,
	})
}

// GetCaptcha 生成一道内置 SVG 算术验证码。
func (h *Handler) GetCaptcha(w http.ResponseWriter, r *http.Request) {
	id, dataURL, ttl, err := h.captcha.Generate()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成验证码失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"captcha_id":   id,
		"svg_data_url": dataURL,
		"expires_in":   ttl,
	})
}

type registerRequest struct {
	Username       string `json:"username"`
	DisplayName    string `json:"display_name"`
	ClientSalt     string `json:"client_salt"`
	KDFIterations  int    `json:"kdf_iterations"`
	AuthKey        string `json:"auth_key"`
	ConfirmAuthKey string `json:"confirm_auth_key"`
	CaptchaID      string `json:"captcha_id"`
	CaptchaAnswer  string `json:"captcha_answer"`
	InviteCode     string `json:"invite_code"`
	DeviceID       string `json:"device_id"`
	DeviceName     string `json:"device_name"`
	Platform       string `json:"platform"`
	Scope          string `json:"scope"`
}

// Register 开放自助注册接口（严格端到端加密：仅接收客户端本地派生的 auth_key 与随机盐值，服务端零明文）。
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	ip := h.auth.ClientIP(r)
	if ok, waitSec := h.regLimiter.Allow("reg:" + ip); !ok {
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("当前 IP 注册过于频繁，请 %d 秒后重试", waitSec))
		return
	}

	policy := h.db.GetRegistrationPolicy()
	if policy.Mode == "closed" {
		writeError(w, http.StatusForbidden, "当前暂未开放新用户自助注册")
		return
	}

	var req registerRequest
	if err := decodeJSON(w, r, 32*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}

	if policy.RequireCaptcha {
		if !h.captcha.Verify(req.CaptchaID, req.CaptchaAnswer) {
			h.regLimiter.RecordFailure("reg:" + ip)
			writeError(w, http.StatusBadRequest, "验证码错误或已过期，请刷新后重试")
			return
		}
	}

	username := strings.TrimSpace(req.Username)
	if len(username) < 3 || len(username) > 32 || !usernamePattern.MatchString(username) {
		writeError(w, http.StatusBadRequest, "用户名需为 3~32 位字母/数字/._-，且以字母或数字开头")
		return
	}
	if reservedUsernames[strings.ToLower(username)] {
		writeError(w, http.StatusBadRequest, "该用户名为系统保留名称，请更换其他用户名")
		return
	}

	clientSalt := strings.TrimSpace(req.ClientSalt)
	authKey := strings.TrimSpace(req.AuthKey)
	confirmKey := strings.TrimSpace(req.ConfirmAuthKey)
	if len(clientSalt) < 16 || len(clientSalt) > 128 || len(authKey) < 32 || len(authKey) > 128 {
		writeError(w, http.StatusBadRequest, "客户端密钥派生参数不合法")
		return
	}
	if authKey != confirmKey {
		writeError(w, http.StatusBadRequest, "两次输入的主密码不一致")
		return
	}
	kdfIter := req.KDFIterations
	if kdfIter < crypto.DefaultKDFIterations {
		kdfIter = crypto.DefaultKDFIterations
	}

	if policy.MaxUsers > 0 {
		if total, err := h.db.CountAllUsers(); err == nil && total >= policy.MaxUsers {
			writeError(w, http.StatusForbidden, "同步中心注册名额已满，请稍后再试")
			return
		}
	}

	// 检查用户名是否已被占用（先于扣减邀请码执行，防止重名白白消耗邀请码）
	if _, err := h.db.GetUserByUsername(username); err == nil {
		writeError(w, http.StatusConflict, "该用户名已被注册，请更换")
		return
	}

	quotaMB := policy.DefaultQuotaMB
	if quotaMB < 1 {
		quotaMB = 10
	}
	maxRev := policy.DefaultMaxRevisions
	if maxRev < 1 {
		maxRev = 10
	}

	inviteCode := strings.TrimSpace(req.InviteCode)
	if policy.Mode == "invite" && inviteCode == "" {
		writeError(w, http.StatusBadRequest, "当前为邀请制注册，请输入有效邀请码")
		return
	}
	if inviteCode != "" {
		inv, err := h.db.ValidateInviteCode(inviteCode)
		if err != nil {
			h.regLimiter.RecordFailure("reg:" + ip)
			if errors.Is(err, db.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "邀请码不存在，请核对后重试")
			} else {
				writeError(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		if inv.QuotaMB > 0 {
			quotaMB = inv.QuotaMB
		}
	}

	hash, err := crypto.HashAuthKey(authKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码哈希计算失败")
		return
	}

	if inviteCode != "" {
		if _, err := h.db.ConsumeInviteCode(inviteCode); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}
	if len([]rune(displayName)) > 32 {
		displayName = string([]rune(displayName)[:32])
	}

	u, err := h.db.CreateUserWithIP(username, displayName, "user", clientSalt, kdfIter, hash, quotaMB, maxRev, ip)
	if errors.Is(err, db.ErrAlreadyExists) {
		writeError(w, http.StatusConflict, "该用户名已被注册，请更换")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "注册失败，请稍后重试")
		return
	}

	// 记录一次 IP 注册计数（限流防批量注册）
	h.regLimiter.RecordFailure("reg:" + ip)
	h.log.Info("新用户自助注册成功: user=%s ip=%s quota=%dMB invite=%t", u.Username, ip, u.QuotaMB, inviteCode != "")
	h.issueSessionResponse(w, r, u, req.Scope, req.DeviceID, req.DeviceName, req.Platform, ip, "user_register", http.StatusCreated)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	raw := strings.TrimSpace(req.RefreshToken)
	if raw == "" {
		writeError(w, http.StatusBadRequest, "缺少 refresh_token")
		return
	}

	rt, err := h.db.ValidateRefreshToken(raw)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "刷新令牌无效或已失效，请重新登录")
		return
	}
	u, err := h.db.GetUserByID(rt.UserID)
	if err != nil || u.Status != "active" {
		writeError(w, http.StatusUnauthorized, "账号不可用")
		return
	}
	if rt.DeviceID != "" && h.db.IsDeviceRevoked(u.ID, rt.DeviceID) {
		writeError(w, http.StatusUnauthorized, "该设备已被管理员或本人下线")
		return
	}

	// 轮转 Refresh Token，防重放
	h.db.RevokeRefreshToken(raw)
	newRefresh, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "签发刷新令牌失败")
		return
	}
	refreshTTL := time.Duration(h.cfg.RefreshTokenTTLDays) * 24 * time.Hour
	if err := h.db.CreateRefreshToken(u.ID, rt.DeviceID, newRefresh, r.UserAgent(), h.auth.ClientIP(r), refreshTTL); err != nil {
		writeError(w, http.StatusInternalServerError, "保存新会话失败")
		return
	}

	accessTTL := time.Duration(h.cfg.AccessTokenTTLHours) * time.Hour
	now := time.Now()
	accessToken, err := crypto.SignJWT(h.auth.Secret(), crypto.TokenClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		DeviceID: rt.DeviceID,
		Scope:    "sync",
		IssuedAt: now.Unix(),
		Expires:  now.Add(accessTTL).Unix(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "签发访问令牌失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"refresh_token": newRefresh,
		"expires_in":    int(accessTTL.Seconds()),
		"device_id":     rt.DeviceID,
		"user": map[string]any{
			"id":           u.ID,
			"username":     u.Username,
			"display_name": u.DisplayName,
			"role":         u.Role,
			"totp_enabled": u.TOTPEnabled,
		},
	})
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	_ = decodeJSON(w, r, 16*1024, &req)
	var uid, devID string
	if strings.TrimSpace(req.RefreshToken) != "" {
		uid, devID = h.db.RevokeRefreshTokenAndDevice(req.RefreshToken)
	}
	if uid == "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			if claims, err := crypto.VerifyJWT(h.auth.Secret(), strings.TrimSpace(authz[7:])); err == nil && claims.Scope == "sync" && claims.DeviceID != "" {
				_ = h.db.RevokeDevice(claims.UserID, claims.DeviceID)
				uid, devID = claims.UserID, claims.DeviceID
			}
		}
	}
	if uid != "" && devID != "" && devID != "web" {
		h.hub.DisconnectDevice(uid, devID)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.SessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.auth.IsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "用户不存在")
		return
	}
	rev, _ := h.db.GetLatestRevision(u.ID)
	devs, _ := h.db.ListDevices(u.ID)
	var latestVer int64
	if rev != nil {
		latestVer = rev.Version
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":            u.ID,
			"username":      u.Username,
			"display_name":  u.DisplayName,
			"role":          u.Role,
			"status":        u.Status,
			"totp_enabled":  u.TOTPEnabled,
			"quota_mb":      u.QuotaMB,
			"max_revisions": u.MaxRevisions,
			"created_at":    u.CreatedAt,
			"last_login_at": u.LastLoginAt,
		},
		"latest_version": latestVer,
		"device_count":   len(devs),
		"app_name":       version.AppName,
		"app_version":    version.Version,
	})
}

type changePasswordRequest struct {
	CurrentAuthKey  string `json:"current_auth_key"`
	NewClientSalt   string `json:"new_client_salt"`
	NewKDFIter      int    `json:"new_kdf_iterations"`
	NewAuthKey      string `json:"new_auth_key"`
	ConfirmAuthKey  string `json:"confirm_auth_key"`
	KickOtherDevice bool   `json:"kick_other_devices"`
}

// ChangePassword 前后端双重校验新密码与确认密码一致，并校验当前凭据。
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req changePasswordRequest
	if err := decodeJSON(w, r, 32*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	if req.CurrentAuthKey == "" || req.NewAuthKey == "" || req.ConfirmAuthKey == "" || req.NewClientSalt == "" {
		writeError(w, http.StatusBadRequest, "请完整填写当前密码、新密码及确认新密码")
		return
	}
	if req.NewAuthKey != req.ConfirmAuthKey {
		writeError(w, http.StatusBadRequest, "两次输入的新密码不一致")
		return
	}
	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if !crypto.VerifyAuthKey(req.CurrentAuthKey, u.AuthVerifierHash) {
		writeError(w, http.StatusUnauthorized, "当前密码错误")
		return
	}
	newHash, err := crypto.HashAuthKey(req.NewAuthKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "密码哈希计算失败")
		return
	}
	iter := req.NewKDFIter
	if iter < 10000 {
		iter = crypto.DefaultKDFIterations
	}
	if err := h.db.UpdateUserAuth(u.ID, req.NewClientSalt, iter, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "更新密码失败")
		return
	}
	if req.KickOtherDevice {
		_ = h.db.RevokeAllUserSessions(u.ID)
		h.hub.DisconnectDevice(u.ID, "")
	}
	h.db.AddAuditLog(u.ID, u.Username, "change_password", u.Username, h.auth.ClientIP(r), claims.DeviceID, "password updated")
	h.log.Info("用户修改密码: user=%s ip=%s", u.Username, h.auth.ClientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) Setup2FA(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	secret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 2FA 密钥失败")
		return
	}
	h.totpMu.Lock()
	h.pendingTOTP[u.ID] = secret
	h.totpMu.Unlock()

	uri := crypto.BuildOTPAuthURI(version.AppName, u.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

type toggle2FARequest struct {
	CurrentAuthKey string `json:"current_auth_key"`
	TOTPCode       string `json:"totp_code"`
}

func (h *Handler) Enable2FA(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req toggle2FARequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if !crypto.VerifyAuthKey(req.CurrentAuthKey, u.AuthVerifierHash) {
		writeError(w, http.StatusUnauthorized, "当前密码错误")
		return
	}
	h.totpMu.Lock()
	secret := h.pendingTOTP[u.ID]
	h.totpMu.Unlock()
	if secret == "" {
		writeError(w, http.StatusBadRequest, "请先生成 2FA 密钥")
		return
	}
	if !crypto.VerifyTOTP(secret, req.TOTPCode, time.Now()) {
		writeError(w, http.StatusBadRequest, "动态验证码不正确，请确认手机时间准确后重试")
		return
	}
	enc, err := crypto.EncryptSecret(h.auth.Secret(), secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存 2FA 密钥失败")
		return
	}
	if err := h.db.SetUserTOTP(u.ID, enc, true); err != nil {
		writeError(w, http.StatusInternalServerError, "启用 2FA 失败")
		return
	}
	h.totpMu.Lock()
	delete(h.pendingTOTP, u.ID)
	h.totpMu.Unlock()

	h.db.AddAuditLog(u.ID, u.Username, "enable_2fa", u.Username, h.auth.ClientIP(r), claims.DeviceID, "totp enabled")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": true})
}

func (h *Handler) Disable2FA(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	var req toggle2FARequest
	if err := decodeJSON(w, r, 16*1024, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体格式无效")
		return
	}
	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "用户不存在")
		return
	}
	if !u.TOTPEnabled {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})
		return
	}
	if !crypto.VerifyAuthKey(req.CurrentAuthKey, u.AuthVerifierHash) {
		writeError(w, http.StatusUnauthorized, "当前密码错误")
		return
	}
	secret, err := crypto.DecryptSecret(h.auth.Secret(), u.TOTPSecretEnc)
	if err != nil || !crypto.VerifyTOTP(secret, req.TOTPCode, time.Now()) {
		writeError(w, http.StatusBadRequest, "动态验证码不正确")
		return
	}
	if err := h.db.SetUserTOTP(u.ID, "", false); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "用户不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "关闭 2FA 失败")
		return
	}
	h.db.AddAuditLog(u.ID, u.Username, "disable_2fa", u.Username, h.auth.ClientIP(r), claims.DeviceID, "totp disabled")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})
}
