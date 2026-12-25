package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/websocket"
	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/hub"
	"github.com/vbskycn/myssh-sync/internal/middleware"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	// 桌面客户端与 Web 管理台可能来自 tauri://localhost 或自建域名，认证已由一次性 Ticket 严格保障。
	CheckOrigin: func(r *http.Request) bool { return true },
}

func (h *Handler) SyncStatus(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	rev, err := h.db.GetLatestRevision(claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询同步版本失败")
		return
	}
	if rev == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"has_data":       false,
			"latest_version": 0,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"has_data":       true,
		"latest_version": rev.Version,
		"device_id":      rev.DeviceID,
		"device_name":    rev.DeviceName,
		"blob_size":      rev.BlobSize,
		"sha256":         rev.SHA256,
		"updated_at":     rev.CreatedAt,
	})
}

func (h *Handler) GetBundle(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if verStr := strings.TrimSpace(r.URL.Query().Get("version")); verStr != "" {
		ver, err := strconv.ParseInt(verStr, 10, 64)
		if err != nil || ver <= 0 {
			writeError(w, http.StatusBadRequest, "无效的版本号")
			return
		}
		blob, err := h.db.GetRevisionBlob(claims.UserID, ver)
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "指定版本不存在")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "读取同步数据失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"version":        ver,
			"encrypted_blob": blob,
		})
		return
	}

	blob, ver, err := h.db.GetLatestBlob(claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取同步数据失败")
		return
	}
	if ver == 0 || blob == "" {
		writeError(w, http.StatusNotFound, "该账号尚未上传过同步数据")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":        ver,
		"encrypted_blob": blob,
	})
}

type pushBundleRequest struct {
	DeviceID      string          `json:"device_id"`
	DeviceName    string          `json:"device_name"`
	Platform      string          `json:"platform"`
	BaseVersion   *int64          `json:"base_version"`
	EncryptedBlob json.RawMessage `json:"encrypted_blob"`
}

func (h *Handler) PostBundle(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxBundleBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "请求体读取失败或超过单次上传体积上限")
		return
	}
	defer r.Body.Close()

	var req pushBundleRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体 JSON 格式错误")
		return
	}

	trimmed := strings.TrimSpace(string(req.EncryptedBlob))
	if trimmed == "" || trimmed == "null" {
		writeError(w, http.StatusBadRequest, "encrypted_blob 不能为空")
		return
	}
	var blobStr string
	if trimmed[0] == '"' {
		if err := json.Unmarshal(req.EncryptedBlob, &blobStr); err != nil {
			blobStr = trimmed
		}
	} else {
		blobStr = trimmed
	}
	if !json.Valid([]byte(blobStr)) {
		writeError(w, http.StatusBadRequest, "encrypted_blob 必须是合法 JSON 密文信封")
		return
	}

	u, err := h.db.GetUserByID(claims.UserID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "用户不存在")
		return
	}

	devID := strings.TrimSpace(req.DeviceID)
	if devID == "" {
		devID = claims.DeviceID
	}
	if devID == "" {
		devID = "unknown-device"
	}
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName = "MySSH Device"
	}
	ip := h.auth.ClientIP(r)

	newVer, latestBlob, latestVer, err := h.db.SaveRevision(
		u.ID,
		devID,
		devName,
		req.Platform,
		ip,
		blobStr,
		req.BaseVersion,
		u.MaxRevisions,
		u.QuotaMB,
	)
	if errors.Is(err, db.ErrVersionConflict) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":          "服务端已存在更新版本，请先拉取合并后再推送",
			"conflict":       true,
			"latest_version": latestVer,
			"encrypted_blob": latestBlob,
		})
		return
	}
	if errors.Is(err, db.ErrQuotaExceeded) {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("同步密文超过账号配额（%d MB）", u.QuotaMB))
		return
	}
	if err != nil {
		h.log.Error("保存同步版本失败: user=%s err=%v", u.Username, err)
		writeError(w, http.StatusInternalServerError, "保存同步版本失败")
		return
	}

	// 仅广播给同一账号下的其他在线设备
	h.hub.BroadcastToUser(u.ID, hub.EventMessage{
		Type:       "SYNC_UPDATED",
		Version:    newVer,
		DeviceID:   devID,
		DeviceName: devName,
	})
	h.db.AddAuditLog(u.ID, u.Username, "sync_push", fmt.Sprintf("v%d", newVer), ip, devID, fmt.Sprintf("device=%s bytes=%d", devName, len(blobStr)))
	h.log.Info("同步推送成功: user=%s rev=v%d device=%s bytes=%d", u.Username, newVer, devName, len(blobStr))

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": newVer,
	})
}

func (h *Handler) ListRevisions(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	maxRev := 10
	if u, err := h.db.GetUserByID(claims.UserID); err == nil && u.MaxRevisions > 0 {
		maxRev = u.MaxRevisions
	}
	list, err := h.db.ListRevisions(claims.UserID, maxRev)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取同步历史失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revisions":     list,
		"max_revisions": maxRev,
		"can_rollback":  true,
		"plan":          "self-hosted",
	})
}

func (h *Handler) MyDevices(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	devs, err := h.db.ListDevices(claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取设备列表失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

func (h *Handler) RevokeMyDevice(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "缺少设备 ID")
		return
	}
	if err := h.db.RevokeDevice(claims.UserID, deviceID); err != nil {
		writeError(w, http.StatusInternalServerError, "下线设备失败")
		return
	}
	h.hub.DisconnectDevice(claims.UserID, deviceID)
	h.db.AddAuditLog(claims.UserID, claims.Username, "device_revoke", deviceID, h.auth.ClientIP(r), claims.DeviceID, "revoked by owner")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handler) IssueWSTicket(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID == "" {
		deviceID = claims.DeviceID
	}
	ticket, err := h.hub.IssueTicket(claims.UserID, deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "签发 WebSocket 票据失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":     ticket,
		"expires_in": 30,
	})
}

func (h *Handler) HandleWS(w http.ResponseWriter, r *http.Request) {
	ticket := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticket == "" {
		writeError(w, http.StatusUnauthorized, "缺少 WebSocket 一次性票据")
		return
	}
	userID, deviceID, ok := h.hub.ConsumeTicket(ticket)
	if !ok {
		writeError(w, http.StatusUnauthorized, "WebSocket 票据无效或已过期")
		return
	}
	u, err := h.db.GetUserByID(userID)
	if err != nil || u.Status != "active" {
		writeError(w, http.StatusUnauthorized, "账号不可用")
		return
	}
	if deviceID != "" && h.db.IsDeviceRevoked(userID, deviceID) {
		writeError(w, http.StatusUnauthorized, "设备已下线")
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	client := h.hub.RegisterClient(userID, deviceID, conn)
	go client.WritePump()
	client.ReadPump()
}
