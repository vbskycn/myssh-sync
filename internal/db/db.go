package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/vbskycn/myssh-sync/internal/crypto"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrAlreadyExists   = errors.New("already exists")
	ErrVersionConflict = errors.New("version conflict")
	ErrQuotaExceeded   = errors.New("quota exceeded")
)

type DB struct {
	path string
	conn *sql.DB
	mu   sync.RWMutex
}

type User struct {
	ID               string  `json:"id"`
	Username         string  `json:"username"`
	DisplayName      string  `json:"display_name"`
	Role             string  `json:"role"`   // "admin" | "user"
	Status           string  `json:"status"` // "active" | "disabled"
	ClientSalt       string  `json:"-"`
	KDFIterations    int     `json:"-"`
	AuthVerifierHash string  `json:"-"`
	TOTPSecretEnc    string  `json:"-"`
	TOTPEnabled      bool    `json:"totp_enabled"`
	QuotaMB          int64   `json:"quota_mb"`
	MaxRevisions     int     `json:"max_revisions"`
	RegisterIP       string  `json:"register_ip,omitempty"`
	CreatedAt        string  `json:"created_at"`
	UpdatedAt        string  `json:"updated_at"`
	LastLoginAt      *string `json:"last_login_at"`
	// 聚合统计字段（供管理后台列表展示）
	DeviceCount   int     `json:"device_count"`
	RevisionCount int     `json:"revision_count"`
	LatestVersion int64   `json:"latest_version"`
	StorageBytes  int64   `json:"storage_bytes"`
	LastSyncAt    *string `json:"last_sync_at"`
}

// RegistrationPolicy 控制系统自助注册策略（持久化于 server_settings 表）。
type RegistrationPolicy struct {
	Mode                string `json:"mode"` // "open" | "invite" | "closed"
	DefaultQuotaMB      int64  `json:"default_quota_mb"`
	DefaultMaxRevisions int    `json:"default_max_revisions"`
	MaxUsers            int    `json:"max_users"` // 0 表示不限制
	RequireCaptcha      bool   `json:"require_captcha"`
}

type InviteCode struct {
	Code      string  `json:"code"`
	Note      string  `json:"note"`
	MaxUses   int     `json:"max_uses"`
	UsedCount int     `json:"used_count"`
	QuotaMB   int64   `json:"quota_mb"`
	CreatedBy string  `json:"created_by"`
	ExpiresAt *string `json:"expires_at"`
	Disabled  bool    `json:"disabled"`
	CreatedAt string  `json:"created_at"`
}

type ListUsersFilter struct {
	Search   string
	Role     string
	Status   string
	Sort     string
	Page     int
	PageSize int
}

type Device struct {
	ID         string  `json:"id"`
	UserID     string  `json:"user_id"`
	Username   string  `json:"username,omitempty"`
	Name       string  `json:"name"`
	Platform   string  `json:"platform"`
	LastIP     string  `json:"last_ip"`
	LastSyncAt *string `json:"last_sync_at"`
	CreatedAt  string  `json:"created_at"`
	RevokedAt  *string `json:"revoked_at"`
}

type RevisionInfo struct {
	Version    int64  `json:"version"`
	UserID     string `json:"user_id"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	BlobSize   int64  `json:"blob_size"`
	SHA256     string `json:"sha256"`
	CreatedAt  string `json:"created_at"`
}

type RefreshToken struct {
	ID         string
	UserID     string
	DeviceID   string
	TokenHash  string
	UserAgent  string
	IP         string
	ExpiresAt  time.Time
	CreatedAt  string
	LastUsedAt *string
	RevokedAt  *string
}

type AuditLog struct {
	ID        int64  `json:"id"`
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	IP        string `json:"ip"`
	DeviceID  string `json:"device_id"`
	Detail    string `json:"detail"`
	CreatedAt string `json:"created_at"`
}

type OverviewStats struct {
	TotalUsers       int   `json:"total_users"`
	ActiveUsers      int   `json:"active_users"`
	TotalDevices     int   `json:"total_devices"`
	TotalRevisions   int64 `json:"total_revisions"`
	TotalStorageByte int64 `json:"total_storage_bytes"`
	TodaySyncs       int64 `json:"today_syncs"`
}

func Open(dbPath string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}
	conn, err := openSQLiteConn(dbPath)
	if err != nil {
		return nil, err
	}
	d := &DB{path: dbPath, conn: conn}
	if err := d.initTables(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return d, nil
}

func openSQLiteConn(dbPath string) (*sql.DB, error) {
	conn, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	conn.SetMaxOpenConns(1)
	return conn, nil
}

func (d *DB) Path() string {
	return d.path
}

func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		return d.conn.Close()
	}
	return nil
}

// Reopen 在还原备份后以写锁原子切换底层 SQLite 连接，无需重启进程也能立即生效。
func (d *DB) Reopen() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		_ = d.conn.Close()
	}
	conn, err := openSQLiteConn(d.path)
	if err != nil {
		return err
	}
	d.conn = conn
	return d.initTablesLocked()
}

// WithWriteLock 供备份还原模块在替换物理文件期间安全暂停读写并关闭当前句柄。
func (d *DB) WithFileSwap(fn func(dbPath string) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.conn != nil {
		_, _ = d.conn.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
		_ = d.conn.Close()
		d.conn = nil
	}

	swapErr := fn(d.path)

	conn, reopenErr := openSQLiteConn(d.path)
	if reopenErr != nil {
		if swapErr != nil {
			return fmt.Errorf("swap failed (%w) and reopen failed (%v)", swapErr, reopenErr)
		}
		return reopenErr
	}
	d.conn = conn
	if initErr := d.initTablesLocked(); initErr != nil {
		if swapErr != nil {
			return fmt.Errorf("swap failed (%w) and init failed (%v)", swapErr, initErr)
		}
		return initErr
	}
	return swapErr
}

// ExportSnapshot 使用 SQLite VACUUM INTO 生成一致性热备份单文件，避免 WAL 脏读。
func (d *DB) ExportSnapshot(destPath string) error {
	d.mu.RLock()
	defer d.mu.RUnlock()

	_ = os.Remove(destPath)
	escaped := strings.ReplaceAll(destPath, "'", "''")
	_, err := d.conn.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

// Compact 在低峰自动备份后整理 WAL 并回收删除旧修订留下的空闲页，防止数据库文件长期膨胀。
func (d *DB) Compact() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.conn.Exec("PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		return err
	}
	_, err := d.conn.Exec("VACUUM;")
	return err
}

func (d *DB) initTables() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.initTablesLocked()
}

func (d *DB) initTablesLocked() error {
	schema := `
	PRAGMA journal_mode = WAL;
	PRAGMA busy_timeout = 5000;
	PRAGMA foreign_keys = ON;

	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE COLLATE NOCASE,
		display_name TEXT NOT NULL DEFAULT '',
		role TEXT NOT NULL DEFAULT 'user',
		status TEXT NOT NULL DEFAULT 'active',
		client_salt TEXT NOT NULL,
		kdf_iterations INTEGER NOT NULL DEFAULT 100000,
		auth_verifier_hash TEXT NOT NULL,
		totp_secret_enc TEXT NOT NULL DEFAULT '',
		totp_enabled INTEGER NOT NULL DEFAULT 0,
		quota_mb INTEGER NOT NULL DEFAULT 100,
		max_revisions INTEGER NOT NULL DEFAULT 30,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		last_login_at TEXT
	);

	CREATE TABLE IF NOT EXISTS devices (
		id TEXT NOT NULL,
		user_id TEXT NOT NULL,
		name TEXT NOT NULL,
		platform TEXT NOT NULL DEFAULT 'Unknown',
		last_ip TEXT NOT NULL DEFAULT '',
		last_sync_at TEXT,
		created_at TEXT NOT NULL,
		revoked_at TEXT,
		PRIMARY KEY (user_id, id),
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

	CREATE TABLE IF NOT EXISTS refresh_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		device_id TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		user_agent TEXT NOT NULL DEFAULT '',
		ip TEXT NOT NULL DEFAULT '',
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL,
		last_used_at TEXT,
		revoked_at TEXT,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_dev ON refresh_tokens(user_id, device_id);

	CREATE TABLE IF NOT EXISTS sync_revisions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		version INTEGER NOT NULL,
		device_id TEXT NOT NULL,
		device_name TEXT NOT NULL,
		encrypted_blob TEXT NOT NULL,
		blob_size INTEGER NOT NULL DEFAULT 0,
		sha256 TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		UNIQUE (user_id, version),
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_sync_revisions_user_ver ON sync_revisions(user_id, version DESC);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		ip TEXT NOT NULL DEFAULT '',
		device_id TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(id DESC);
	CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id, id DESC);

	CREATE TABLE IF NOT EXISTS server_settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS invite_codes (
		code TEXT PRIMARY KEY COLLATE NOCASE,
		note TEXT NOT NULL DEFAULT '',
		max_uses INTEGER NOT NULL DEFAULT 1,
		used_count INTEGER NOT NULL DEFAULT 0,
		quota_mb INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		expires_at TEXT,
		disabled INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	);
	`
	if _, err := d.conn.Exec(schema); err != nil {
		return err
	}
	// 兼容旧数据库在线升级：追加 register_ip 列（已存在时忽略错误）
	_, _ = d.conn.Exec(`ALTER TABLE users ADD COLUMN register_ip TEXT NOT NULL DEFAULT ''`)
	// 启动时幂等去重同账号同名同平台的遗留幽灵设备，仅保留每台电脑最近同步的 1 条活跃会话
	_, _, _ = d.cleanupDevicesLocked(true, 0)
	return nil
}

func DefaultRegistrationPolicy() RegistrationPolicy {
	return RegistrationPolicy{
		Mode:                "open",
		DefaultQuotaMB:      10,
		DefaultMaxRevisions: 10,
		MaxUsers:            5000,
		RequireCaptcha:      true,
	}
}

func (d *DB) GetRegistrationPolicy() RegistrationPolicy {
	p := DefaultRegistrationPolicy()
	raw, ok, err := d.GetSetting("registration_policy")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return p
	}
	var parsed RegistrationPolicy
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return p
	}
	switch parsed.Mode {
	case "open", "invite", "closed":
		p.Mode = parsed.Mode
	}
	if parsed.DefaultQuotaMB >= 1 && parsed.DefaultQuotaMB <= 10240 {
		p.DefaultQuotaMB = parsed.DefaultQuotaMB
	}
	if parsed.DefaultMaxRevisions >= 1 && parsed.DefaultMaxRevisions <= 200 {
		p.DefaultMaxRevisions = parsed.DefaultMaxRevisions
	}
	if parsed.MaxUsers >= 0 {
		p.MaxUsers = parsed.MaxUsers
	}
	p.RequireCaptcha = parsed.RequireCaptcha
	return p
}

func (d *DB) SaveRegistrationPolicy(p RegistrationPolicy) error {
	switch p.Mode {
	case "open", "invite", "closed":
	default:
		p.Mode = "open"
	}
	if p.DefaultQuotaMB < 1 {
		p.DefaultQuotaMB = 10
	}
	if p.DefaultMaxRevisions < 1 {
		p.DefaultMaxRevisions = 10
	}
	if p.MaxUsers < 0 {
		p.MaxUsers = 0
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return d.SetSetting("registration_policy", string(b))
}

func (d *DB) GetSetting(key string) (string, bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var val string
	err := d.conn.QueryRow(`SELECT value FROM server_settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (d *DB) SetSetting(key, value string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, err := d.conn.Exec(`
		INSERT INTO server_settings (key, value, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, value, nowUTC())
	return err
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// ── Admin Bootstrap ──────────────────────────────────────────────────────────

// EnsureInitialAdmin 在尚无管理员账号时创建初始管理员；返回 (created, username, generatedPassword, error)。
func (d *DB) EnsureInitialAdmin(username, initPass string, quotaMB int64, maxRev int) (bool, string, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	var count int
	if err := d.conn.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin'`).Scan(&count); err != nil {
		return false, "", "", err
	}
	if count > 0 {
		return false, "", "", nil
	}

	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	generated := ""
	pass := strings.TrimSpace(initPass)
	if pass == "" {
		raw, err := crypto.RandomHex(12)
		if err != nil {
			return false, "", "", err
		}
		pass = "MySSH-" + raw[:12]
		generated = pass
	}

	clientSalt, err := crypto.RandomHex(16)
	if err != nil {
		return false, "", "", err
	}
	authKey, err := crypto.DeriveClientAuthKey(pass, clientSalt, crypto.DefaultKDFIterations)
	if err != nil {
		return false, "", "", err
	}
	verifierHash, err := crypto.HashAuthKey(authKey)
	if err != nil {
		return false, "", "", err
	}
	uid, err := crypto.RandomHex(16)
	if err != nil {
		return false, "", "", err
	}
	ts := nowUTC()
	_, err = d.conn.Exec(`
		INSERT INTO users (id, username, display_name, role, status, client_salt, kdf_iterations, auth_verifier_hash, quota_mb, max_revisions, created_at, updated_at)
		VALUES (?, ?, ?, 'admin', 'active', ?, ?, ?, ?, ?, ?, ?)
	`, uid, username, "管理员", clientSalt, crypto.DefaultKDFIterations, verifierHash, quotaMB, maxRev, ts, ts)
	if err != nil {
		return false, "", "", err
	}
	return true, username, generated, nil
}

// ── Users ────────────────────────────────────────────────────────────────────

func (d *DB) GetUserByUsername(username string) (*User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return scanUser(d.conn.QueryRow(`
		SELECT id, username, display_name, role, status, client_salt, kdf_iterations,
		       auth_verifier_hash, totp_secret_enc, totp_enabled, quota_mb, max_revisions,
		       created_at, updated_at, last_login_at
		FROM users WHERE username = ? COLLATE NOCASE
	`, strings.TrimSpace(username)))
}

func (d *DB) GetUserByID(id string) (*User, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return scanUser(d.conn.QueryRow(`
		SELECT id, username, display_name, role, status, client_salt, kdf_iterations,
		       auth_verifier_hash, totp_secret_enc, totp_enabled, quota_mb, max_revisions,
		       created_at, updated_at, last_login_at
		FROM users WHERE id = ?
	`, id))
}

func scanUser(row *sql.Row) (*User, error) {
	var u User
	var totpInt int
	var lastLogin sql.NullString
	err := row.Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.Status,
		&u.ClientSalt, &u.KDFIterations, &u.AuthVerifierHash,
		&u.TOTPSecretEnc, &totpInt, &u.QuotaMB, &u.MaxRevisions,
		&u.CreatedAt, &u.UpdatedAt, &lastLogin,
	)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = totpInt == 1
	if lastLogin.Valid {
		v := lastLogin.String
		u.LastLoginAt = &v
	}
	return &u, nil
}

func (d *DB) CreateUser(username, displayName, role, clientSalt string, kdfIter int, verifierHash string, quotaMB int64, maxRev int) (*User, error) {
	return d.CreateUserWithIP(username, displayName, role, clientSalt, kdfIter, verifierHash, quotaMB, maxRev, "")
}

func (d *DB) CreateUserWithIP(username, displayName, role, clientSalt string, kdfIter int, verifierHash string, quotaMB int64, maxRev int, registerIP string) (*User, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	uid, err := crypto.RandomHex(16)
	if err != nil {
		return nil, err
	}
	if role != "admin" {
		role = "user"
	}
	if kdfIter < 10000 {
		kdfIter = crypto.DefaultKDFIterations
	}
	if quotaMB < 1 {
		quotaMB = 10
	}
	if maxRev < 1 {
		maxRev = 10
	}
	ts := nowUTC()
	_, err = d.conn.Exec(`
		INSERT INTO users (id, username, display_name, role, status, client_salt, kdf_iterations, auth_verifier_hash, quota_mb, max_revisions, register_ip, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?)
	`, uid, strings.TrimSpace(username), strings.TrimSpace(displayName), role, clientSalt, kdfIter, verifierHash, quotaMB, maxRev, strings.TrimSpace(registerIP), ts, ts)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, err
	}
	return &User{
		ID:            uid,
		Username:      strings.TrimSpace(username),
		DisplayName:   strings.TrimSpace(displayName),
		Role:          role,
		Status:        "active",
		ClientSalt:    clientSalt,
		KDFIterations: kdfIter,
		QuotaMB:       quotaMB,
		MaxRevisions:  maxRev,
		RegisterIP:    strings.TrimSpace(registerIP),
		CreatedAt:     ts,
		UpdatedAt:     ts,
	}, nil
}

func (d *DB) CountAllUsers() (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var n int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (d *DB) ListUsers(search string, page, pageSize int) ([]User, int, error) {
	return d.ListUsersAdvanced(ListUsersFilter{
		Search:   search,
		Page:     page,
		PageSize: pageSize,
	})
}

func (d *DB) ListUsersAdvanced(f ListUsersFilter) ([]User, int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if f.Page < 1 {
		f.Page = 1
	}
	if f.PageSize < 1 {
		f.PageSize = 20
	}

	var conds []string
	var args []any
	if s := strings.TrimSpace(f.Search); s != "" {
		conds = append(conds, "(u.username LIKE ? OR u.display_name LIKE ? OR u.register_ip LIKE ?)")
		like := "%" + s + "%"
		args = append(args, like, like, like)
	}
	if f.Role == "admin" || f.Role == "user" {
		conds = append(conds, "u.role = ?")
		args = append(args, f.Role)
	}
	if f.Status == "active" || f.Status == "disabled" {
		conds = append(conds, "u.status = ?")
		args = append(args, f.Status)
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := d.conn.QueryRow("SELECT COUNT(*) FROM users u "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	orderBy := "CASE WHEN u.role = 'admin' THEN 0 ELSE 1 END, u.created_at DESC"
	switch f.Sort {
	case "storage_desc":
		orderBy = "storage_bytes DESC, u.created_at DESC"
	case "last_login_desc":
		orderBy = "COALESCE(u.last_login_at, '') DESC, u.created_at DESC"
	case "username_asc":
		orderBy = "u.username COLLATE NOCASE ASC"
	case "created_asc":
		orderBy = "u.created_at ASC"
	case "created_desc":
		orderBy = "u.created_at DESC"
	}

	offset := (f.Page - 1) * f.PageSize
	queryArgs := append(append([]any{}, args...), f.PageSize, offset)
	rows, err := d.conn.Query(`
		SELECT u.id, u.username, u.display_name, u.role, u.status, u.totp_enabled,
		       u.quota_mb, u.max_revisions, COALESCE(u.register_ip, ''), u.created_at, u.updated_at, u.last_login_at,
		       (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS device_count,
		       (SELECT COUNT(*) FROM sync_revisions r WHERE r.user_id = u.id) AS revision_count,
		       COALESCE((SELECT MAX(version) FROM sync_revisions r WHERE r.user_id = u.id), 0) AS latest_version,
		       COALESCE((SELECT SUM(blob_size) FROM sync_revisions r WHERE r.user_id = u.id), 0) AS storage_bytes,
		       (SELECT MAX(created_at) FROM sync_revisions r WHERE r.user_id = u.id) AS last_sync_at
		FROM users u
		`+where+`
		ORDER BY `+orderBy+`
		LIMIT ? OFFSET ?
	`, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	list := make([]User, 0)
	for rows.Next() {
		var u User
		var totpInt int
		var lastLogin, lastSync sql.NullString
		if err := rows.Scan(
			&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.Status, &totpInt,
			&u.QuotaMB, &u.MaxRevisions, &u.RegisterIP, &u.CreatedAt, &u.UpdatedAt, &lastLogin,
			&u.DeviceCount, &u.RevisionCount, &u.LatestVersion, &u.StorageBytes, &lastSync,
		); err != nil {
			return nil, 0, err
		}
		u.TOTPEnabled = totpInt == 1
		if lastLogin.Valid {
			v := lastLogin.String
			u.LastLoginAt = &v
		}
		if lastSync.Valid {
			v := lastSync.String
			u.LastSyncAt = &v
		}
		list = append(list, u)
	}
	return list, total, rows.Err()
}

// PurgeOldRevisions 清理指定用户的历史密文快照（仅保留最新 keep 条，默认 1 条），快速释放空间。
func (d *DB) PurgeOldRevisions(userID string, keep int) (int64, int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if keep < 1 {
		keep = 1
	}
	var beforeCount, beforeBytes int64
	_ = d.conn.QueryRow(`SELECT COUNT(*), COALESCE(SUM(blob_size), 0) FROM sync_revisions WHERE user_id = ?`, userID).Scan(&beforeCount, &beforeBytes)
	res, err := d.conn.Exec(`
		DELETE FROM sync_revisions
		WHERE user_id = ? AND version NOT IN (
			SELECT version FROM sync_revisions WHERE user_id = ? ORDER BY version DESC LIMIT ?
		)
	`, userID, userID, keep)
	if err != nil {
		return 0, 0, err
	}
	deleted, _ := res.RowsAffected()
	var afterBytes int64
	_ = d.conn.QueryRow(`SELECT COALESCE(SUM(blob_size), 0) FROM sync_revisions WHERE user_id = ?`, userID).Scan(&afterBytes)
	freed := beforeBytes - afterBytes
	if freed < 0 {
		freed = 0
	}
	if deleted > 0 {
		_, _ = d.conn.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
		_, _ = d.conn.Exec("VACUUM;")
	}
	return deleted, freed, nil
}

// ── Invite Codes ─────────────────────────────────────────────────────────────

func (d *DB) CreateInviteCode(code, note, createdBy string, maxUses int, quotaMB int64, expiresAt *string) (*InviteCode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		raw, err := crypto.RandomHex(5)
		if err != nil {
			return nil, err
		}
		code = "MYSSH-" + strings.ToUpper(raw[:8])
	}
	if maxUses < 1 {
		maxUses = 1
	}
	if quotaMB < 0 {
		quotaMB = 0
	}
	ts := nowUTC()
	var exp any
	if expiresAt != nil && strings.TrimSpace(*expiresAt) != "" {
		exp = strings.TrimSpace(*expiresAt)
	}
	_, err := d.conn.Exec(`
		INSERT INTO invite_codes (code, note, max_uses, used_count, quota_mb, created_by, expires_at, disabled, created_at)
		VALUES (?, ?, ?, 0, ?, ?, ?, 0, ?)
	`, code, strings.TrimSpace(note), maxUses, quotaMB, createdBy, exp, ts)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, err
	}
	return &InviteCode{
		Code:      code,
		Note:      strings.TrimSpace(note),
		MaxUses:   maxUses,
		UsedCount: 0,
		QuotaMB:   quotaMB,
		CreatedBy: createdBy,
		ExpiresAt: expiresAt,
		Disabled:  false,
		CreatedAt: ts,
	}, nil
}

func (d *DB) ListInviteCodes() ([]InviteCode, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	rows, err := d.conn.Query(`
		SELECT code, note, max_uses, used_count, quota_mb, created_by, expires_at, disabled, created_at
		FROM invite_codes
		ORDER BY created_at DESC
		LIMIT 200
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]InviteCode, 0)
	for rows.Next() {
		var c InviteCode
		var exp sql.NullString
		var dis int
		if err := rows.Scan(&c.Code, &c.Note, &c.MaxUses, &c.UsedCount, &c.QuotaMB, &c.CreatedBy, &exp, &dis, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Disabled = dis == 1
		if exp.Valid && exp.String != "" {
			v := exp.String
			c.ExpiresAt = &v
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) DeleteInviteCode(code string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM invite_codes WHERE code = ? COLLATE NOCASE`, strings.TrimSpace(code))
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

// ValidateInviteCode 预校验邀请码是否有效并返回其可选配额。
func (d *DB) ValidateInviteCode(code string) (*InviteCode, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.getValidInviteLocked(code)
}

func (d *DB) getValidInviteLocked(code string) (*InviteCode, error) {
	var c InviteCode
	var exp sql.NullString
	var dis int
	err := d.conn.QueryRow(`
		SELECT code, note, max_uses, used_count, quota_mb, created_by, expires_at, disabled, created_at
		FROM invite_codes WHERE code = ? COLLATE NOCASE
	`, strings.TrimSpace(code)).Scan(&c.Code, &c.Note, &c.MaxUses, &c.UsedCount, &c.QuotaMB, &c.CreatedBy, &exp, &dis, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Disabled = dis == 1
	if exp.Valid && exp.String != "" {
		v := exp.String
		c.ExpiresAt = &v
		if t, parseErr := time.Parse(time.RFC3339, v); parseErr == nil && time.Now().UTC().After(t) {
			return nil, errors.New("邀请码已过期")
		}
	}
	if c.Disabled {
		return nil, errors.New("邀请码已禁用")
	}
	if c.UsedCount >= c.MaxUses {
		return nil, errors.New("邀请码已达到使用次数上限")
	}
	return &c, nil
}

// ConsumeInviteCode 原子递增邀请码使用次数（带并发上限保护）。
func (d *DB) ConsumeInviteCode(code string) (*InviteCode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, err := d.getValidInviteLocked(code)
	if err != nil {
		return nil, err
	}
	res, err := d.conn.Exec(`
		UPDATE invite_codes SET used_count = used_count + 1
		WHERE code = ? COLLATE NOCASE AND disabled = 0 AND used_count < max_uses
	`, c.Code)
	if err != nil {
		return nil, err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return nil, errors.New("邀请码已失效或次数已用尽")
	}
	c.UsedCount++
	return c, nil
}

func (d *DB) UpdateUser(id, displayName, role, status string, quotaMB int64, maxRev int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if role != "admin" {
		role = "user"
	}
	if status != "disabled" {
		status = "active"
	}
	res, err := d.conn.Exec(`
		UPDATE users
		SET display_name = ?, role = ?, status = ?, quota_mb = ?, max_revisions = ?, updated_at = ?
		WHERE id = ?
	`, strings.TrimSpace(displayName), role, status, quotaMB, maxRev, nowUTC(), id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func (d *DB) UpdateUserAuth(id, clientSalt string, kdfIter int, verifierHash string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`
		UPDATE users
		SET client_salt = ?, kdf_iterations = ?, auth_verifier_hash = ?, updated_at = ?
		WHERE id = ?
	`, clientSalt, kdfIter, verifierHash, nowUTC(), id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func (d *DB) TouchUserLogin(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, _ = d.conn.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, nowUTC(), id)
}

func (d *DB) SetUserTOTP(id, secretEnc string, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	flag := 0
	if enabled {
		flag = 1
	}
	res, err := d.conn.Exec(`
		UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, updated_at = ? WHERE id = ?
	`, secretEnc, flag, nowUTC(), id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

func (d *DB) CountActiveAdmins() (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var n int
	err := d.conn.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&n)
	return n, err
}

func (d *DB) DeleteUser(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	res, err := d.conn.Exec(`DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return ErrNotFound
	}
	return nil
}

// ── Devices & Refresh Tokens ─────────────────────────────────────────────────

func (d *DB) UpsertDevice(userID, deviceID, name, platform, ip string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.TrimSpace(deviceID) == "" {
		deviceID = "unknown-device"
	}
	if strings.TrimSpace(name) == "" {
		name = "MySSH Device"
	}
	if strings.TrimSpace(platform) == "" {
		platform = "Desktop"
	}
	ts := nowUTC()
	_, err := d.conn.Exec(`
		INSERT INTO devices (id, user_id, name, platform, last_ip, last_sync_at, created_at, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
		ON CONFLICT(user_id, id) DO UPDATE SET
			name = excluded.name,
			platform = excluded.platform,
			last_ip = excluded.last_ip,
			last_sync_at = excluded.last_sync_at,
			revoked_at = NULL
	`, deviceID, userID, name, platform, ip, ts, ts)
	return err
}

func (d *DB) IsDeviceRevoked(userID, deviceID string) bool {
	if deviceID == "" {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	var revoked sql.NullString
	err := d.conn.QueryRow(`SELECT revoked_at FROM devices WHERE user_id = ? AND id = ?`, userID, deviceID).Scan(&revoked)
	if err != nil {
		return false
	}
	return revoked.Valid && revoked.String != ""
}

func (d *DB) ListDevices(userID string) ([]Device, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var rows *sql.Rows
	var err error
	if userID != "" {
		rows, err = d.conn.Query(`
			SELECT d.id, d.user_id, u.username, d.name, d.platform, d.last_ip, d.last_sync_at, d.created_at, d.revoked_at
			FROM devices d
			JOIN users u ON u.id = d.user_id
			WHERE d.user_id = ? AND d.revoked_at IS NULL
			ORDER BY COALESCE(d.last_sync_at, d.created_at) DESC
		`, userID)
	} else {
		rows, err = d.conn.Query(`
			SELECT d.id, d.user_id, u.username, d.name, d.platform, d.last_ip, d.last_sync_at, d.created_at, d.revoked_at
			FROM devices d
			JOIN users u ON u.id = d.user_id
			WHERE d.revoked_at IS NULL
			ORDER BY COALESCE(d.last_sync_at, d.created_at) DESC
		`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]Device, 0)
	for rows.Next() {
		var dev Device
		var lastSync, revoked sql.NullString
		if err := rows.Scan(&dev.ID, &dev.UserID, &dev.Username, &dev.Name, &dev.Platform, &dev.LastIP, &lastSync, &dev.CreatedAt, &revoked); err != nil {
			return nil, err
		}
		if lastSync.Valid {
			v := lastSync.String
			dev.LastSyncAt = &v
		}
		if revoked.Valid {
			v := revoked.String
			dev.RevokedAt = &v
		}
		list = append(list, dev)
	}
	return list, rows.Err()
}

func (d *DB) RevokeDevice(userID, deviceID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ts := nowUTC()
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id = ?`, ts, userID, deviceID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`, ts, userID, deviceID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) RevokeAllUserSessions(userID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ts := nowUTC()
	tx, err := d.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, ts, userID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, ts, userID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) CreateRefreshToken(userID, deviceID, rawToken, userAgent, ip string, ttl time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	id, err := crypto.RandomHex(12)
	if err != nil {
		return err
	}
	hash := crypto.SHA256Hex([]byte(rawToken))
	ts := nowUTC()
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339)
	_, err = d.conn.Exec(`
		INSERT INTO refresh_tokens (id, user_id, device_id, token_hash, user_agent, ip, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, id, userID, deviceID, hash, userAgent, ip, exp, ts)
	return err
}

func (d *DB) ValidateRefreshToken(rawToken string) (*RefreshToken, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	hash := crypto.SHA256Hex([]byte(rawToken))
	var rt RefreshToken
	var expStr string
	var lastUsed, revoked sql.NullString
	err := d.conn.QueryRow(`
		SELECT id, user_id, device_id, token_hash, user_agent, ip, expires_at, created_at, last_used_at, revoked_at
		FROM refresh_tokens WHERE token_hash = ?
	`, hash).Scan(&rt.ID, &rt.UserID, &rt.DeviceID, &rt.TokenHash, &rt.UserAgent, &rt.IP, &expStr, &rt.CreatedAt, &lastUsed, &revoked)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if revoked.Valid && revoked.String != "" {
		return nil, ErrNotFound
	}
	exp, err := time.Parse(time.RFC3339, expStr)
	if err != nil || time.Now().UTC().After(exp) {
		return nil, ErrNotFound
	}
	rt.ExpiresAt = exp
	_, _ = d.conn.Exec(`UPDATE refresh_tokens SET last_used_at = ? WHERE id = ?`, nowUTC(), rt.ID)
	return &rt, nil
}

func isGenericDeviceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "", "myssh desktop", "myssh windows", "myssh macos", "myssh linux", "myssh device", "desktop", "windows", "macos", "linux", "unknown":
		return true
	default:
		return false
	}
}

// RevokeDuplicateDevicesByName 同一账号下使用相同真实电脑名与系统平台重新登录时自动去重旧 device_id。
func (d *DB) RevokeDuplicateDevicesByName(userID, keepDeviceID, name, platform string) ([]string, error) {
	if strings.TrimSpace(userID) == "" || isGenericDeviceName(name) {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	cleanName := strings.ToLower(strings.TrimSpace(name))
	cleanPlat := strings.ToLower(strings.TrimSpace(platform))
	if cleanPlat == "" {
		cleanPlat = "desktop"
	}

	rows, err := d.conn.Query(`
		SELECT id FROM devices
		WHERE user_id = ? AND id != ? AND revoked_at IS NULL
		  AND LOWER(TRIM(name)) = ? AND LOWER(TRIM(platform)) = ?
	`, userID, strings.TrimSpace(keepDeviceID), cleanName, cleanPlat)
	if err != nil {
		return nil, err
	}
	var oldIDs []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			oldIDs = append(oldIDs, id)
		}
	}
	rows.Close()
	if len(oldIDs) == 0 {
		return nil, nil
	}

	ts := nowUTC()
	tx, err := d.conn.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	for _, oldID := range oldIDs {
		if _, err := tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id = ? AND revoked_at IS NULL`, ts, userID, oldID); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`, ts, userID, oldID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return oldIDs, nil
}

// CleanupDevices 批量清理重复的同机遗留设备（每台电脑仅保留最新同步的 1 条）及长期未活跃设备。
func (d *DB) CleanupDevices(dedup bool, inactiveDays int) (dedupCount int64, staleCount int64, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cleanupDevicesLocked(dedup, inactiveDays)
}

func (d *DB) cleanupDevicesLocked(dedup bool, inactiveDays int) (dedupCount int64, staleCount int64, err error) {

	ts := nowUTC()
	tx, err := d.conn.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	if dedup {
		type devRow struct{ id, userID, name, platform string }
		rows, qErr := tx.Query(`
			SELECT id, user_id, name, platform
			FROM devices
			WHERE revoked_at IS NULL
			ORDER BY COALESCE(last_sync_at, created_at) DESC, created_at DESC, rowid DESC
		`)
		if qErr != nil {
			return 0, 0, qErr
		}
		seen := make(map[string]struct{})
		var dupTargets []devRow
		for rows.Next() {
			var r devRow
			if sErr := rows.Scan(&r.id, &r.userID, &r.name, &r.platform); sErr != nil {
				rows.Close()
				return 0, 0, sErr
			}
			if isGenericDeviceName(r.name) {
				continue
			}
			key := r.userID + "\x00" + strings.ToLower(strings.TrimSpace(r.name)) + "\x00" + strings.ToLower(strings.TrimSpace(r.platform))
			if _, exists := seen[key]; exists {
				dupTargets = append(dupTargets, r)
			} else {
				seen[key] = struct{}{}
			}
		}
		rows.Close()

		for _, r := range dupTargets {
			res, eErr := tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id = ? AND revoked_at IS NULL`, ts, r.userID, r.id)
			if eErr != nil {
				return 0, 0, eErr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				dedupCount += n
			}
			_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`, ts, r.userID, r.id)
		}
	}

	if inactiveDays > 0 {
		cutoff := time.Now().UTC().Add(-time.Duration(inactiveDays) * 24 * time.Hour).Format(time.RFC3339)
		rows, qErr := tx.Query(`SELECT id, user_id FROM devices WHERE revoked_at IS NULL AND COALESCE(last_sync_at, created_at) < ?`, cutoff)
		if qErr != nil {
			return 0, 0, qErr
		}
		type target struct{ id, userID string }
		var staleTargets []target
		for rows.Next() {
			var t target
			if rows.Scan(&t.id, &t.userID) == nil {
				staleTargets = append(staleTargets, t)
			}
		}
		rows.Close()
		for _, t := range staleTargets {
			res, eErr := tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id = ? AND revoked_at IS NULL`, ts, t.userID, t.id)
			if eErr != nil {
				return 0, 0, eErr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				staleCount += n
			}
			_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`, ts, t.userID, t.id)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return dedupCount, staleCount, nil
}

// RevokeRefreshToken 仅作废单条刷新令牌（用于 Refresh Token 轮转防重放，不影响设备在线状态）。
func (d *DB) RevokeRefreshToken(rawToken string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	hash := crypto.SHA256Hex([]byte(rawToken))
	_, _ = d.conn.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUTC(), hash)
}

func (d *DB) RevokeRefreshTokenAndDevice(rawToken string) (userID, deviceID string) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return "", ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	hash := crypto.SHA256Hex([]byte(rawToken))
	_ = d.conn.QueryRow(`SELECT user_id, device_id FROM refresh_tokens WHERE token_hash = ?`, hash).Scan(&userID, &deviceID)

	ts := nowUTC()
	tx, err := d.conn.Begin()
	if err != nil {
		_, _ = d.conn.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ?`, ts, hash)
		return userID, deviceID
	}
	defer tx.Rollback()

	_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, ts, hash)
	if userID != "" && deviceID != "" && deviceID != "web" {
		_, _ = tx.Exec(`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND id = ? AND revoked_at IS NULL`, ts, userID, deviceID)
		_, _ = tx.Exec(`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL`, ts, userID, deviceID)
	}
	_ = tx.Commit()
	return userID, deviceID
}

// ── Sync Revisions (严格按 user_id 隔离 + 乐观锁并发保护) ─────────────────────

func (d *DB) GetLatestRevision(userID string) (*RevisionInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var rev RevisionInfo
	err := d.conn.QueryRow(`
		SELECT version, user_id, device_id, device_name, blob_size, sha256, created_at
		FROM sync_revisions
		WHERE user_id = ?
		ORDER BY version DESC
		LIMIT 1
	`, userID).Scan(&rev.Version, &rev.UserID, &rev.DeviceID, &rev.DeviceName, &rev.BlobSize, &rev.SHA256, &rev.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rev, nil
}

func (d *DB) GetLatestBlob(userID string) (string, int64, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var blob string
	var version int64
	err := d.conn.QueryRow(`
		SELECT encrypted_blob, version
		FROM sync_revisions
		WHERE user_id = ?
		ORDER BY version DESC
		LIMIT 1
	`, userID).Scan(&blob, &version)
	if err == sql.ErrNoRows {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	return blob, version, nil
}

func (d *DB) GetRevisionBlob(userID string, version int64) (string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var blob string
	err := d.conn.QueryRow(`
		SELECT encrypted_blob FROM sync_revisions WHERE user_id = ? AND version = ?
	`, userID, version).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	return blob, err
}

func (d *DB) ListRevisions(userID string, limit int) ([]RevisionInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.conn.Query(`
		SELECT version, user_id, device_id, device_name, blob_size, sha256, created_at
		FROM sync_revisions
		WHERE user_id = ?
		ORDER BY version DESC
		LIMIT ?
	`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := make([]RevisionInfo, 0)
	for rows.Next() {
		var r RevisionInfo
		if err := rows.Scan(&r.Version, &r.UserID, &r.DeviceID, &r.DeviceName, &r.BlobSize, &r.SHA256, &r.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

// SaveRevision 使用 baseVersion 实现乐观锁：若提供 baseVersion >= 0 且与当前版本不一致，返回 ErrVersionConflict 及最新密文供客户端合并。
func (d *DB) SaveRevision(userID, deviceID, deviceName, platform, ip, encryptedBlob string, baseVersion *int64, maxRevisions int, quotaMB int64) (int64, string, int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	tx, err := d.conn.Begin()
	if err != nil {
		return 0, "", 0, err
	}
	defer tx.Rollback()

	var currentVersion int64
	var latestBlob string
	err = tx.QueryRow(`
		SELECT version, encrypted_blob FROM sync_revisions
		WHERE user_id = ? ORDER BY version DESC LIMIT 1
	`, userID).Scan(&currentVersion, &latestBlob)
	if err != nil && err != sql.ErrNoRows {
		return 0, "", 0, err
	}

	if baseVersion != nil && *baseVersion != currentVersion {
		return currentVersion, latestBlob, currentVersion, ErrVersionConflict
	}

	blobSize := int64(len(encryptedBlob))
	if quotaMB > 0 {
		if blobSize > quotaMB*1024*1024 {
			return 0, "", currentVersion, ErrQuotaExceeded
		}
	}

	nextVersion := currentVersion + 1
	ts := nowUTC()
	sum := crypto.SHA256Hex([]byte(encryptedBlob))
	_, err = tx.Exec(`
		INSERT INTO sync_revisions (user_id, version, device_id, device_name, encrypted_blob, blob_size, sha256, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, userID, nextVersion, deviceID, deviceName, encryptedBlob, blobSize, sum, ts)
	if err != nil {
		return 0, "", currentVersion, err
	}

	if deviceID != "" {
		if platform == "" {
			platform = "Desktop"
		}
		_, err = tx.Exec(`
			INSERT INTO devices (id, user_id, name, platform, last_ip, last_sync_at, created_at, revoked_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
			ON CONFLICT(user_id, id) DO UPDATE SET
				name = excluded.name,
				last_ip = excluded.last_ip,
				last_sync_at = excluded.last_sync_at
		`, deviceID, userID, deviceName, platform, ip, ts, ts)
		if err != nil {
			return 0, "", currentVersion, err
		}
	}

	if maxRevisions <= 0 {
		maxRevisions = 5
	}
	_, _ = tx.Exec(`
		DELETE FROM sync_revisions
		WHERE user_id = ? AND version NOT IN (
			SELECT version FROM sync_revisions WHERE user_id = ? ORDER BY version DESC LIMIT ?
		)
	`, userID, userID, maxRevisions)

	if err := tx.Commit(); err != nil {
		return 0, "", currentVersion, err
	}
	return nextVersion, "", nextVersion, nil
}

// ── Audit Logs & Overview ────────────────────────────────────────────────────

func (d *DB) AddAuditLog(userID, username, action, target, ip, deviceID, detail string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, _ = d.conn.Exec(`
		INSERT INTO audit_logs (user_id, username, action, target, ip, device_id, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, userID, username, action, target, ip, deviceID, detail, nowUTC())
	// 控制审计日志上限防爆盘（保留最近 10000 条）
	_, _ = d.conn.Exec(`
		DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 10000)
	`)
}

func (d *DB) ListAuditLogs(userID, actionPrefix, search string, page, pageSize int) ([]AuditLog, int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var conds []string
	var args []any
	if userID != "" {
		conds = append(conds, "user_id = ?")
		args = append(args, userID)
	}
	if a := strings.TrimSpace(actionPrefix); a != "" {
		conds = append(conds, "action LIKE ?")
		args = append(args, a+"%")
	}
	if s := strings.TrimSpace(search); s != "" {
		conds = append(conds, "(username LIKE ? OR action LIKE ? OR target LIKE ? OR ip LIKE ? OR detail LIKE ?)")
		like := "%" + s + "%"
		args = append(args, like, like, like, like, like)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := d.conn.QueryRow("SELECT COUNT(*) FROM audit_logs "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	qArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := d.conn.Query(`
		SELECT id, user_id, username, action, target, ip, device_id, detail, created_at
		FROM audit_logs
		`+where+`
		ORDER BY id DESC
		LIMIT ? OFFSET ?
	`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	list := make([]AuditLog, 0)
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.UserID, &a.Username, &a.Action, &a.Target, &a.IP, &a.DeviceID, &a.Detail, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		list = append(list, a)
	}
	return list, total, rows.Err()
}

func (d *DB) GetOverviewStats() (*OverviewStats, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var s OverviewStats
	_ = d.conn.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&s.TotalUsers)
	_ = d.conn.QueryRow(`SELECT COUNT(*) FROM users WHERE status = 'active'`).Scan(&s.ActiveUsers)
	_ = d.conn.QueryRow(`SELECT COUNT(*) FROM devices WHERE revoked_at IS NULL`).Scan(&s.TotalDevices)
	_ = d.conn.QueryRow(`SELECT COUNT(*), COALESCE(SUM(blob_size), 0) FROM sync_revisions`).Scan(&s.TotalRevisions, &s.TotalStorageByte)
	todayPrefix := time.Now().UTC().Format("2006-01-02")
	_ = d.conn.QueryRow(`SELECT COUNT(*) FROM sync_revisions WHERE created_at LIKE ?`, todayPrefix+"%").Scan(&s.TodaySyncs)
	return &s, nil
}
