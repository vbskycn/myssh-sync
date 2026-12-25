package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

const (
	DefaultKDFIterations = 100000
	argon2Time           = 3
	argon2Memory         = 64 * 1024 // 64 MiB
	argon2Threads        = 4
	argon2KeyLen         = 32
)

// RandomHex 生成指定字节数的密码学安全随机十六进制字符串。
func RandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SHA256Hex 返回输入的 SHA-256 十六进制摘要。
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// DeriveClientAuthKey 按与客户端完全一致的算法从明文口令与盐值派生鉴权密钥。
// 仅在服务端初始化默认管理员账号时使用，常规登录时客户端在本地计算并仅上传 authKey。
func DeriveClientAuthKey(password, clientSaltHex string, iterations int) (string, error) {
	salt, err := hex.DecodeString(clientSaltHex)
	if err != nil {
		return "", fmt.Errorf("invalid client salt: %w", err)
	}
	if iterations <= 0 {
		iterations = DefaultKDFIterations
	}
	masterKey := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("myssh:auth:v1"))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// DeriveClientSyncKey 仅供单测模拟客户端派生本地端到端同步密钥，服务端永不调用。
func DeriveClientSyncKey(password, clientSaltHex string, iterations int) (string, error) {
	salt, err := hex.DecodeString(clientSaltHex)
	if err != nil {
		return "", fmt.Errorf("invalid client salt: %w", err)
	}
	if iterations <= 0 {
		iterations = DefaultKDFIterations
	}
	masterKey := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	mac := hmac.New(sha256.New, masterKey)
	mac.Write([]byte("myssh:sync:v1"))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// FakeSaltForUsername 为不存在的用户名返回确定性伪盐值，防止通过 prelogin 枚举账号。
func FakeSaltForUsername(serverSecret []byte, username string) string {
	mac := hmac.New(sha256.New, serverSecret)
	mac.Write([]byte("myssh:fake-salt:v1:" + strings.ToLower(strings.TrimSpace(username))))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// HashAuthKey 使用 Argon2id 对客户端上传的 authKey 二次加盐哈希存储。
func HashAuthKey(authKey string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(authKey), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2Memory,
		argon2Time,
		argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyAuthKey 校验客户端上传的 authKey 与存库 Argon2id 哈希是否匹配。
func VerifyAuthKey(authKey, encodedHash string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	computed := argon2.IDKey([]byte(authKey), salt, t, mem, p, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1
}

// EncryptSecret 使用服务端持久化密钥对 TOTP Secret 等内部凭据做 AES-256-GCM 加密。
func EncryptSecret(serverSecret []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(serverSecret)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawStdEncoding.EncodeToString(ct), nil
}

// DecryptSecret 解密服务端内部加密存储的凭据。
func DecryptSecret(serverSecret []byte, encoded string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(serverSecret)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// TokenClaims 定义访问令牌载荷。
type TokenClaims struct {
	UserID   string `json:"sub"`
	Username string `json:"usr"`
	Role     string `json:"role"`
	DeviceID string `json:"dev,omitempty"`
	Scope    string `json:"scp"` // "sync" | "web"
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
}

// SignJWT 生成 HS256 JWT。
func SignJWT(serverSecret []byte, claims TokenClaims) (string, error) {
	headerBytes := []byte(`{"alg":"HS256","typ":"JWT"}`)
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	h := base64.RawURLEncoding.EncodeToString(headerBytes)
	p := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := h + "." + p
	mac := hmac.New(sha256.New, serverSecret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// VerifyJWT 验证 HS256 JWT 签名及有效期。
func VerifyJWT(serverSecret []byte, token string) (*TokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, serverSecret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || subtle.ConstantTimeCompare(expectedSig, gotSig) != 1 {
		return nil, errors.New("invalid token signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid token payload")
	}
	var claims TokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("corrupted token claims")
	}
	if time.Now().Unix() > claims.Expires {
		return nil, errors.New("token expired")
	}
	return &claims, nil
}

// GenerateTOTPSecret 生成 20 字节 Base32 TOTP 密钥（RFC 6238）。
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// BuildOTPAuthURI 生成标准认证器二维码 URI。
func BuildOTPAuthURI(issuer, username, secret string) string {
	label := url.PathEscape(issuer + ":" + username)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// VerifyTOTP 校验 6 位 TOTP 验证码，容忍前后各 1 个 30 秒时间窗口。
func VerifyTOTP(secret, code string, now time.Time) bool {
	clean := strings.TrimSpace(code)
	if len(clean) != 6 {
		return false
	}
	if _, err := strconv.Atoi(clean); err != nil {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return false
	}
	step := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(key, step+delta)), []byte(clean)) == 1 {
			return true
		}
	}
	return false
}

func totpCode(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", binCode%1000000)
}
