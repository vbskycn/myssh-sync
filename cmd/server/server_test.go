package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/vbskycn/myssh-sync/internal/backup"
	"github.com/vbskycn/myssh-sync/internal/config"
	"github.com/vbskycn/myssh-sync/internal/crypto"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/handlers"
	"github.com/vbskycn/myssh-sync/internal/hub"
	"github.com/vbskycn/myssh-sync/internal/logger"
	"github.com/vbskycn/myssh-sync/internal/middleware"
	"github.com/vbskycn/myssh-sync/internal/ratelimit"
	"github.com/vbskycn/myssh-sync/internal/sysinfo"
)

type testEnv struct {
	srv     *httptest.Server
	db      *db.DB
	secret  []byte
	backups *backup.Manager
	cleanup func()
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	cfg := &config.Config{
		Port:                "0",
		DataDir:             dir,
		DBPath:              filepath.Join(dir, "sync.db"),
		BackupDir:           filepath.Join(dir, "backups"),
		LogPath:             filepath.Join(dir, "logs", "server.log"),
		ServerSecret:        secret,
		InitAdminUser:       "admin",
		InitAdminPass:       "AdminPass123!",
		DefaultQuotaMB:      100,
		MaxBundleBytes:      25 * 1024 * 1024,
		MaxRevisionsPerUser: 10,
		MaxBackups:          5,
		TrustProxy:          true,
		AccessTokenTTLHours: 2,
		RefreshTokenTTLDays: 30,
	}
	rotLog, err := logger.New(cfg.LogPath, 1024*1024, 3, 100)
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	database, err := db.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	if _, _, _, err := database.EnsureInitialAdmin(cfg.InitAdminUser, cfg.InitAdminPass, 100, 10); err != nil {
		t.Fatalf("init admin: %v", err)
	}
	evHub := hub.New()
	authMw := middleware.NewAuth(cfg.ServerSecret, database, true)
	limiter := ratelimit.New(8, 10*time.Minute, 10*time.Minute)
	bMgr := backup.NewManager(cfg.DataDir, cfg.BackupDir, cfg.MaxBackups, database, func(s []byte) {
		authMw.UpdateSecret(s)
	})
	bSched := backup.NewScheduler(bMgr, database, rotLog)
	sysCol := sysinfo.NewCollector(cfg.DataDir)
	h := handlers.New(cfg, database, evHub, authMw, limiter, bMgr, bSched, sysCol, rotLog)
	mux := buildRouter(h, authMw)
	srv := httptest.NewServer(corsAndSecurityHeaders(mux, nil))

	return &testEnv{
		srv:     srv,
		db:      database,
		secret:  secret,
		backups: bMgr,
		cleanup: func() {
			srv.Close()
			_ = database.Close()
			_ = rotLog.Close()
		},
	}
}

func doJSON(t *testing.T, method, url, bearer string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do req: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func loginUser(t *testing.T, baseURL, username, password, deviceID, deviceName string) (string, string) {
	t.Helper()
	st, pre := doJSON(t, "POST", baseURL+"/api/v1/auth/prelogin", "", map[string]any{"username": username})
	if st != 200 {
		t.Fatalf("prelogin status=%d body=%v", st, pre)
	}
	salt := pre["client_salt"].(string)
	iter := int(pre["kdf_iterations"].(float64))
	authKey, err := crypto.DeriveClientAuthKey(password, salt, iter)
	if err != nil {
		t.Fatalf("derive authKey: %v", err)
	}
	st, res := doJSON(t, "POST", baseURL+"/api/v1/auth/login", "", map[string]any{
		"username":    username,
		"auth_key":    authKey,
		"device_id":   deviceID,
		"device_name": deviceName,
		"platform":    "Windows",
		"scope":       "sync",
	})
	if st != 200 {
		t.Fatalf("login failed status=%d body=%v", st, res)
	}
	return res["access_token"].(string), res["refresh_token"].(string)
}

func TestMultiUserIsolationOptimisticLockAndBackupRestore(t *testing.T) {
	env := newTestEnv(t)
	defer env.cleanup()
	base := env.srv.URL

	// 1. 管理员登录 & 开通家人/同事独立账号 alice
	adminTok, _ := loginUser(t, base, "admin", "AdminPass123!", "win-admin", "Admin PC")

	aliceSalt, _ := crypto.RandomHex(16)
	aliceAuthKey, _ := crypto.DeriveClientAuthKey("AlicePass999!", aliceSalt, 100000)
	st, created := doJSON(t, "POST", base+"/api/v1/admin/users", adminTok, map[string]any{
		"username":         "alice",
		"display_name":     "Alice",
		"role":             "user",
		"client_salt":      aliceSalt,
		"kdf_iterations":   100000,
		"auth_key":         aliceAuthKey,
		"confirm_auth_key": aliceAuthKey,
		"quota_mb":         50,
		"max_revisions":    10,
	})
	if st != 201 {
		t.Fatalf("create alice failed: %d %v", st, created)
	}

	// 2. 普通用户不能访问管理员接口
	aliceTok, aliceRefresh := loginUser(t, base, "alice", "AlicePass999!", "win-alice-1", "Alice Laptop")
	st, _ = doJSON(t, "GET", base+"/api/v1/admin/users", aliceTok, nil)
	if st != 403 {
		t.Fatalf("expected 403 for non-admin, got %d", st)
	}

	// 3. admin 推送密文 v1，alice 应完全隔离看不到 admin 的数据
	zero := int64(0)
	st, pushRes := doJSON(t, "POST", base+"/api/v1/sync/bundle", adminTok, map[string]any{
		"device_id":      "win-admin",
		"device_name":    "Admin PC",
		"base_version":   zero,
		"encrypted_blob": `{"ciphertext":"admin-secret-v1"}`,
	})
	if st != 200 || int64(pushRes["version"].(float64)) != 1 {
		t.Fatalf("admin push v1 failed: %d %v", st, pushRes)
	}

	st, aliceStatus := doJSON(t, "GET", base+"/api/v1/sync/status", aliceTok, nil)
	if st != 200 || aliceStatus["has_data"].(bool) != false {
		t.Fatalf("isolation breach! alice saw data: %v", aliceStatus)
	}

	// 4. 乐观锁冲突校验：admin 若带过期的 base_version=0 再次推送，必须返回 409 + 最新密文
	st, conflictRes := doJSON(t, "POST", base+"/api/v1/sync/bundle", adminTok, map[string]any{
		"device_id":      "win-admin-2",
		"device_name":    "Admin Laptop",
		"base_version":   0,
		"encrypted_blob": `{"ciphertext":"stale-write"}`,
	})
	if st != 409 || conflictRes["conflict"] != true || int64(conflictRes["latest_version"].(float64)) != 1 {
		t.Fatalf("expected 409 conflict with latest_version=1, got %d %v", st, conflictRes)
	}

	// 携带正确 base_version=1 推送成功 -> v2
	st, pushRes2 := doJSON(t, "POST", base+"/api/v1/sync/bundle", adminTok, map[string]any{
		"device_id":      "win-admin-2",
		"device_name":    "Admin Laptop",
		"base_version":   1,
		"encrypted_blob": `{"ciphertext":"admin-secret-v2"}`,
	})
	if st != 200 || int64(pushRes2["version"].(float64)) != 2 {
		t.Fatalf("admin push v2 failed: %d %v", st, pushRes2)
	}

	// 5. Refresh Token 轮转与设备踢下线校验
	st, refRes := doJSON(t, "POST", base+"/api/v1/auth/refresh", "", map[string]any{"refresh_token": aliceRefresh})
	if st != 200 || refRes["access_token"] == "" {
		t.Fatalf("refresh failed: %d %v", st, refRes)
	}
	newAliceTok := refRes["access_token"].(string)
	// 旧 refresh token 不可复用
	st, _ = doJSON(t, "POST", base+"/api/v1/auth/refresh", "", map[string]any{"refresh_token": aliceRefresh})
	if st != 401 {
		t.Fatalf("reused refresh token must fail, got %d", st)
	}

	// 下线 alice 的设备 -> 新 token 立即失效
	st, _ = doJSON(t, "DELETE", base+"/api/v1/sync/devices/win-alice-1", newAliceTok, nil)
	if st != 200 {
		t.Fatalf("revoke device failed: %d", st)
	}
	st, _ = doJSON(t, "GET", base+"/api/v1/sync/status", newAliceTok, nil)
	if st != 401 {
		t.Fatalf("revoked device token must be rejected, got %d", st)
	}

	// 6. 备份与还原测试：在 v2 处备份 -> 推进到 v3 -> 还原到 v2 快照 -> 验证数据回到 v2
	st, bkRes := doJSON(t, "POST", base+"/api/v1/admin/backups", adminTok, nil)
	if st != 200 {
		t.Fatalf("create backup failed: %d %v", st, bkRes)
	}
	bkMap := bkRes["backup"].(map[string]any)
	bkName := bkMap["filename"].(string)

	st, _ = doJSON(t, "POST", base+"/api/v1/sync/bundle", adminTok, map[string]any{
		"device_id":      "win-admin",
		"device_name":    "Admin PC",
		"base_version":   2,
		"encrypted_blob": `{"ciphertext":"admin-secret-v3"}`,
	})
	if st != 200 {
		t.Fatalf("push v3 failed: %d", st)
	}

	st, rstRes := doJSON(t, "POST", base+"/api/v1/admin/backups/"+bkName+"/restore", adminTok, nil)
	if st != 200 {
		t.Fatalf("restore failed: %d %v", st, rstRes)
	}

	st, afterStatus := doJSON(t, "GET", base+"/api/v1/sync/status", adminTok, nil)
	if st != 200 || int64(afterStatus["latest_version"].(float64)) != 2 {
		t.Fatalf("expected restored version 2, got %d %v", st, afterStatus)
	}
}

func TestCORSRejectsUntrustedOriginAndAllowsSameOrigin(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := corsAndSecurityHeaders(inner, []string{"https://trusted.example.com"})

	// 1. 恶意跨站预检被拒绝（403）且不回显 ACAO
	req := httptest.NewRequest(http.MethodOptions, "https://sync.example.com/api/v1/sync/status", nil)
	req.Host = "sync.example.com"
	req.Header.Set("Origin", "https://evil.example.org")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted origin preflight, got %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("must not reflect untrusted origin, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 2. 同源 Web 管理台请求放行
	reqSame := httptest.NewRequest(http.MethodOptions, "https://sync.example.com/api/v1/admin/overview", nil)
	reqSame.Host = "sync.example.com"
	reqSame.Header.Set("Origin", "https://sync.example.com")
	recSame := httptest.NewRecorder()
	handler.ServeHTTP(recSame, reqSame)
	if recSame.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for same-origin preflight, got %d", recSame.Code)
	}
	if recSame.Header().Get("Access-Control-Allow-Origin") != "https://sync.example.com" {
		t.Fatalf("expected same-origin ACAO, got %q", recSame.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. 显式白名单来源放行
	reqAllow := httptest.NewRequest(http.MethodGet, "https://sync.example.com/health", nil)
	reqAllow.Host = "sync.example.com"
	reqAllow.Header.Set("Origin", "https://trusted.example.com")
	recAllow := httptest.NewRecorder()
	handler.ServeHTTP(recAllow, reqAllow)
	if recAllow.Code != http.StatusOK || recAllow.Header().Get("Access-Control-Allow-Origin") != "https://trusted.example.com" {
		t.Fatalf("expected allowlisted origin 200 with ACAO, got %d %q", recAllow.Code, recAllow.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestPublicRegistrationInviteAndAdminMultiUserOps(t *testing.T) {
	env := newTestEnv(t)
	defer env.cleanup()
	base := env.srv.URL

	adminToken, _ := loginUser(t, base, "admin", "AdminPass123!", "admin-dev", "Admin PC")

	// 1. 默认注册策略为 open + require_captcha=true
	st, pol := doJSON(t, http.MethodGet, base+"/api/v1/auth/registration-policy", "", nil)
	if st != http.StatusOK || pol["mode"] != "open" || pol["require_captcha"] != true {
		t.Fatalf("unexpected default registration policy: %d %v", st, pol)
	}

	// 2. 验证码错误必须拒绝注册
	salt, _ := crypto.RandomHex(16)
	authKey, _ := crypto.DeriveClientAuthKey("NewUserPass1!", salt, crypto.DefaultKDFIterations)
	st, capResp := doJSON(t, http.MethodGet, base+"/api/v1/auth/captcha", "", nil)
	if st != http.StatusOK || capResp["captcha_id"] == "" {
		t.Fatalf("captcha endpoint failed: %d %v", st, capResp)
	}
	st, _ = doJSON(t, http.MethodPost, base+"/api/v1/auth/register", "", map[string]any{
		"username":         "newbie1",
		"client_salt":      salt,
		"kdf_iterations":   crypto.DefaultKDFIterations,
		"auth_key":         authKey,
		"confirm_auth_key": authKey,
		"captcha_id":       capResp["captcha_id"],
		"captcha_answer":   "99999",
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong captcha, got %d", st)
	}

	// 3. 管理员切换为关闭验证码 + 邀请码模式，生成专属配额 25MB 邀请码
	st, _ = doJSON(t, http.MethodPut, base+"/api/v1/admin/registration", adminToken, map[string]any{
		"mode":                  "invite",
		"require_captcha":       false,
		"default_quota_mb":      10,
		"default_max_revisions": 10,
		"max_users":             50,
	})
	if st != http.StatusOK {
		t.Fatalf("update registration policy failed: %d", st)
	}
	st, invRes := doJSON(t, http.MethodPost, base+"/api/v1/admin/invites", adminToken, map[string]any{
		"note":     "vip",
		"max_uses": 1,
		"quota_mb": 25,
	})
	if st != http.StatusCreated {
		t.Fatalf("create invite failed: %d %v", st, invRes)
	}
	invCode := invRes["invite"].(map[string]any)["code"].(string)

	// 无邀请码应被拒绝
	st, _ = doJSON(t, http.MethodPost, base+"/api/v1/auth/register", "", map[string]any{
		"username":         "newbie1",
		"client_salt":      salt,
		"kdf_iterations":   crypto.DefaultKDFIterations,
		"auth_key":         authKey,
		"confirm_auth_key": authKey,
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when invite required, got %d", st)
	}

	// 凭有效邀请码注册成功并获 25MB 配额 + 立即可用 Token
	st, regRes := doJSON(t, http.MethodPost, base+"/api/v1/auth/register", "", map[string]any{
		"username":         "newbie1",
		"display_name":     "测试新用户",
		"client_salt":      salt,
		"kdf_iterations":   crypto.DefaultKDFIterations,
		"auth_key":         authKey,
		"confirm_auth_key": authKey,
		"invite_code":      invCode,
		"scope":            "sync",
		"device_id":        "dev-newbie-1",
		"device_name":      "Newbie PC",
	})
	if st != http.StatusCreated {
		t.Fatalf("register with invite failed: %d %v", st, regRes)
	}
	userObj := regRes["user"].(map[string]any)
	newUserID := userObj["id"].(string)
	newUserToken := regRes["access_token"].(string)
	if int(userObj["quota_mb"].(float64)) != 25 {
		t.Fatalf("expected invite quota 25MB, got %v", userObj["quota_mb"])
	}

	// 新用户推送 2 个版本后，管理员一键清理旧快照应释放空间并保留最新 1 版
	for i := 0; i < 2; i++ {
		st, _ = doJSON(t, http.MethodPost, base+"/api/v1/sync/bundle", newUserToken, map[string]any{
			"device_id":      "dev-newbie-1",
			"device_name":    "Newbie PC",
			"base_version":   int64(i),
			"encrypted_blob": `{"format_version":3,"ciphertext":"v3-payload-sample-data-1234567890"}`,
		})
		if st != http.StatusOK {
			t.Fatalf("push %d failed: %d", i+1, st)
		}
	}
	st, purgeRes := doJSON(t, http.MethodPost, base+"/api/v1/admin/users/"+newUserID+"/purge-revisions", adminToken, nil)
	if st != http.StatusOK || int(purgeRes["deleted"].(float64)) != 1 {
		t.Fatalf("expected 1 purged revision, got %d %v", st, purgeRes)
	}

	// 4. 管理员筛选与批量禁用测试
	st, listRes := doJSON(t, http.MethodGet, base+"/api/v1/admin/users?role=user&status=active&sort=storage_desc", adminToken, nil)
	if st != http.StatusOK || int(listRes["total"].(float64)) != 1 {
		t.Fatalf("expected 1 filtered active user, got %d %v", st, listRes)
	}
	st, batchRes := doJSON(t, http.MethodPost, base+"/api/v1/admin/users/batch", adminToken, map[string]any{
		"user_ids": []string{newUserID},
		"action":   "disable",
	})
	if st != http.StatusOK || int(batchRes["affected"].(float64)) != 1 {
		t.Fatalf("expected batch disable 1 user, got %d %v", st, batchRes)
	}
}
