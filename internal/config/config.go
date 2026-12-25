package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config 保存同步服务端全部运行配置，运行秘密不硬编码，缺失时在持久化目录自动生成。
type Config struct {
	Port                string
	DataDir             string
	DBPath              string
	BackupDir           string
	LogPath             string
	ServerSecret        []byte
	InitAdminUser       string
	InitAdminPass       string
	DefaultQuotaMB      int64
	MaxBundleBytes      int64
	MaxRevisionsPerUser int
	MaxBackups          int
	TrustProxy          bool
	AccessTokenTTLHours int
	RefreshTokenTTLDays int
	CORSAllowedOrigins  []string
}

func Load() (*Config, error) {
	port := getEnv("PORT", "8822")
	dataDir := getEnv("DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	dbPath := getEnv("DB_PATH", filepath.Join(dataDir, "myssh-sync.db"))
	backupDir := getEnv("BACKUP_DIR", filepath.Join(dataDir, "backups"))
	logPath := getEnv("LOG_PATH", filepath.Join(dataDir, "logs", "server.log"))

	if err := os.MkdirAll(filepath.Dir(dbPath), 0750); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	if err := os.MkdirAll(backupDir, 0750); err != nil {
		return nil, fmt.Errorf("create backup dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0750); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}

	secret, err := loadOrCreateServerSecret(dataDir, os.Getenv("MYSSH_SERVER_SECRET"))
	if err != nil {
		return nil, err
	}

	maxBundleMB := getEnvInt64("MAX_BUNDLE_MB", 25)
	if maxBundleMB < 1 {
		maxBundleMB = 25
	}
	defaultQuotaMB := getEnvInt64("DEFAULT_QUOTA_MB", 100)
	if defaultQuotaMB < 5 {
		defaultQuotaMB = 100
	}
	maxRev := getEnvInt("MAX_REVISIONS_PER_USER", 5)
	if maxRev < 1 {
		maxRev = 5
	}
	maxBackups := getEnvInt("MAX_BACKUPS", 20)
	if maxBackups < 3 {
		maxBackups = 20
	}

	return &Config{
		Port:                port,
		DataDir:             dataDir,
		DBPath:              dbPath,
		BackupDir:           backupDir,
		LogPath:             logPath,
		ServerSecret:        secret,
		InitAdminUser:       strings.TrimSpace(getEnv("INIT_ADMIN_USER", "admin")),
		InitAdminPass:       strings.TrimSpace(os.Getenv("INIT_ADMIN_PASS")),
		DefaultQuotaMB:      defaultQuotaMB,
		MaxBundleBytes:      maxBundleMB * 1024 * 1024,
		MaxRevisionsPerUser: maxRev,
		MaxBackups:          maxBackups,
		TrustProxy:          getEnvBool("TRUST_PROXY", true),
		AccessTokenTTLHours: getEnvInt("ACCESS_TOKEN_TTL_HOURS", 24),
		RefreshTokenTTLDays: getEnvInt("REFRESH_TOKEN_TTL_DAYS", 90),
		CORSAllowedOrigins:  parseCSVList(os.Getenv("CORS_ALLOWED_ORIGINS")),
	}, nil
}

func parseCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimRight(strings.TrimSpace(part), "/"); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// loadOrCreateServerSecret 读取环境变量或持久化随机密钥，禁止回退固定弱字符串。
func loadOrCreateServerSecret(dataDir, envSecret string) ([]byte, error) {
	trimmed := strings.TrimSpace(envSecret)
	if trimmed != "" && !isPlaceholderSecret(trimmed) {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) >= 32 {
			return decoded[:32], nil
		}
		if len(trimmed) >= 32 {
			return []byte(trimmed)[:32], nil
		}
	}

	secretFile := filepath.Join(dataDir, ".server_secret")
	if raw, err := os.ReadFile(secretFile); err == nil {
		s := strings.TrimSpace(string(raw))
		if decoded, err := hex.DecodeString(s); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate server secret: %w", err)
	}
	if err := os.WriteFile(secretFile, []byte(hex.EncodeToString(buf)+"\n"), 0600); err != nil {
		return nil, fmt.Errorf("persist server secret: %w", err)
	}
	return buf, nil
}

func isPlaceholderSecret(s string) bool {
	lower := strings.ToLower(s)
	for _, p := range []string{"changeme", "change-me", "replace-me", "secret", "your-secret", "example"} {
		if lower == p || strings.Contains(lower, "your-") {
			return true
		}
	}
	return false
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvInt64(key string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(strings.ToLower(os.Getenv(key))); v != "" {
		switch v {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return fallback
}
