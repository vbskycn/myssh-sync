package backup

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/version"
)

const (
	maxRestoreUploadBytes = 200 * 1024 * 1024 // 200MB
	dbArchiveEntry        = "myssh-sync.db"
	secretArchiveEntry    = ".server_secret"
	manifestArchiveEntry  = "manifest.json"
)

type Manifest struct {
	AppName   string            `json:"app_name"`
	Version   string            `json:"version"`
	CreatedAt string            `json:"created_at"`
	Note      string            `json:"note,omitempty"`
	Files     map[string]string `json:"files"` // entry -> sha256 hex
}

type Info struct {
	Filename  string `json:"filename"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
	Kind      string `json:"kind"` // "manual" | "auto" | "pre-restore"
}

type Manager struct {
	mu         sync.Mutex
	dataDir    string
	backupDir  string
	maxBackups int
	database   *db.DB
	onReload   func(newSecret []byte)
}

func NewManager(dataDir, backupDir string, maxBackups int, database *db.DB, onReload func([]byte)) *Manager {
	if maxBackups < 3 {
		maxBackups = 20
	}
	return &Manager{
		dataDir:    dataDir,
		backupDir:  backupDir,
		maxBackups: maxBackups,
		database:   database,
		onReload:   onReload,
	}
}

func (m *Manager) Create(kind, note string) (*Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createLocked(kind, note)
}

func (m *Manager) createLocked(kind, note string) (*Info, error) {
	if err := os.MkdirAll(m.backupDir, 0750); err != nil {
		return nil, err
	}
	if kind != "pre-restore" && kind != "auto" {
		kind = "manual"
	}
	tmpDir, err := os.MkdirTemp("", "myssh-backup-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	snapDB := filepath.Join(tmpDir, dbArchiveEntry)
	if err := m.database.ExportSnapshot(snapDB); err != nil {
		return nil, fmt.Errorf("snapshot sqlite: %w", err)
	}

	files := make(map[string]string)
	dbHash, err := fileSHA256(snapDB)
	if err != nil {
		return nil, err
	}
	files[dbArchiveEntry] = dbHash

	secretPath := filepath.Join(m.dataDir, secretArchiveEntry)
	hasSecret := false
	if _, err := os.Stat(secretPath); err == nil {
		secHash, err := fileSHA256(secretPath)
		if err != nil {
			return nil, err
		}
		files[secretArchiveEntry] = secHash
		hasSecret = true
	}

	loc, _ := resolveLocation()
	nowLocal := time.Now().In(loc)
	nowUTC := nowLocal.UTC()
	manifest := Manifest{
		AppName:   version.AppName,
		Version:   version.Version,
		CreatedAt: nowUTC.Format(time.RFC3339),
		Note:      note,
		Files:     files,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}

	prefix := "myssh-backup"
	switch kind {
	case "pre-restore":
		prefix = "myssh-pre-restore"
	case "auto":
		prefix = "myssh-auto"
	}
	// 文件名使用服务端本地时区（默认 Asia/Shanghai），与每日 03:30 定时调度直观对齐
	filename := fmt.Sprintf("%s-%s.tar.gz", prefix, nowLocal.Format("20060102-150405"))
	destPath := filepath.Join(m.backupDir, filename)
	tmpArchive := destPath + ".tmp"

	f, err := os.OpenFile(tmpArchive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err != nil {
		return nil, err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	writeErr := func() error {
		if err := addFileToTar(tw, snapDB, dbArchiveEntry); err != nil {
			return err
		}
		if hasSecret {
			if err := addFileToTar(tw, secretPath, secretArchiveEntry); err != nil {
				return err
			}
		}
		hdr := &tar.Header{
			Name:    manifestArchiveEntry,
			Mode:    0640,
			Size:    int64(len(manifestBytes)),
			ModTime: nowUTC,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(manifestBytes)
		return err
	}()

	closeErr := tw.Close()
	gzErr := gz.Close()
	fileErr := f.Close()
	if writeErr != nil || closeErr != nil || gzErr != nil || fileErr != nil {
		_ = os.Remove(tmpArchive)
		if writeErr != nil {
			return nil, writeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if gzErr != nil {
			return nil, gzErr
		}
		return nil, fileErr
	}

	if err := os.Rename(tmpArchive, destPath); err != nil {
		_ = os.Remove(tmpArchive)
		return nil, err
	}
	m.pruneLocked()

	st, _ := os.Stat(destPath)
	var size int64
	if st != nil {
		size = st.Size()
	}
	return &Info{
		Filename:  filename,
		Size:      size,
		CreatedAt: nowUTC.Format(time.RFC3339),
		Kind:      kind,
	}, nil
}

func (m *Manager) List() ([]Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listLocked()
}

func (m *Manager) listLocked() ([]Info, error) {
	entries, err := os.ReadDir(m.backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Info{}, nil
		}
		return nil, err
	}
	list := make([]Info, 0)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		kind := "manual"
		if strings.HasPrefix(e.Name(), "myssh-pre-restore-") {
			kind = "pre-restore"
		} else if strings.HasPrefix(e.Name(), "myssh-auto-") {
			kind = "auto"
		}
		list = append(list, Info{
			Filename:  e.Name(),
			Size:      st.Size(),
			CreatedAt: st.ModTime().UTC().Format(time.RFC3339),
			Kind:      kind,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt > list[j].CreatedAt
	})
	return list, nil
}

func (m *Manager) ResolveSafePath(filename string) (string, error) {
	clean := filepath.Base(strings.TrimSpace(filename))
	if clean == "" || clean != filename || !strings.HasSuffix(clean, ".tar.gz") || strings.Contains(clean, "..") {
		return "", errors.New("invalid backup filename")
	}
	full := filepath.Join(m.backupDir, clean)
	if _, err := os.Stat(full); err != nil {
		return "", err
	}
	return full, nil
}

func (m *Manager) Delete(filename string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.ResolveSafePath(filename)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (m *Manager) RestoreFromSnapshot(filename string) (*Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.ResolveSafePath(filename)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return m.restoreFromReaderLocked(f)
}

func (m *Manager) RestoreFromUpload(r io.Reader) (*Info, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restoreFromReaderLocked(io.LimitReader(r, maxRestoreUploadBytes+1))
}

// restoreFromReaderLocked 完整校验压缩归档/SHA256/SQLite 完整性，先留存保护快照再原子替换，失败自动回滚。
func (m *Manager) restoreFromReaderLocked(r io.Reader) (*Info, error) {
	tmpDir, err := os.MkdirTemp("", "myssh-restore-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	uploadFile := filepath.Join(tmpDir, "upload.tar.gz")
	out, err := os.OpenFile(uploadFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(out, r)
	_ = out.Close()
	if err != nil {
		return nil, fmt.Errorf("read backup archive: %w", err)
	}
	if n > maxRestoreUploadBytes {
		return nil, errors.New("backup archive exceeds 200MB limit")
	}

	if err := extractAndVerify(uploadFile, tmpDir); err != nil {
		return nil, err
	}

	candidateDB := filepath.Join(tmpDir, dbArchiveEntry)
	if err := verifySQLiteIntegrity(candidateDB); err != nil {
		return nil, err
	}

	// 还原前自动留存保护快照
	guardInfo, err := m.createLocked("pre-restore", "auto pre-restore guard snapshot")
	if err != nil {
		return nil, fmt.Errorf("create pre-restore guard snapshot: %w", err)
	}

	candidateSecret := filepath.Join(tmpDir, secretArchiveEntry)
	var newSecretBytes []byte
	hasNewSecret := false
	if raw, err := os.ReadFile(candidateSecret); err == nil {
		if decoded, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(decoded) == 32 {
			newSecretBytes = decoded
			hasNewSecret = true
		}
	}

	// 原子替换 DB 与 Secret，若中途失败立即回滚
	swapErr := m.database.WithFileSwap(func(dbPath string) error {
		rollbackDB := dbPath + ".rollback"
		if err := copyFile(dbPath, rollbackDB, 0640); err != nil {
			return fmt.Errorf("stage rollback db: %w", err)
		}
		defer os.Remove(rollbackDB)

		// 清理旧 WAL/SHM 防止与新数据库文件冲突
		_ = os.Remove(dbPath + "-wal")
		_ = os.Remove(dbPath + "-shm")

		if err := copyFile(candidateDB, dbPath, 0640); err != nil {
			_ = copyFile(rollbackDB, dbPath, 0640)
			return fmt.Errorf("replace db: %w", err)
		}

		if hasNewSecret {
			secDest := filepath.Join(m.dataDir, secretArchiveEntry)
			rollbackSec := secDest + ".rollback"
			hadOldSec := copyFile(secDest, rollbackSec, 0600) == nil
			if err := copyFile(candidateSecret, secDest, 0600); err != nil {
				_ = copyFile(rollbackDB, dbPath, 0640)
				if hadOldSec {
					_ = copyFile(rollbackSec, secDest, 0600)
				}
				_ = os.Remove(rollbackSec)
				return fmt.Errorf("replace server secret: %w", err)
			}
			_ = os.Remove(rollbackSec)
		}
		return nil
	})
	if swapErr != nil {
		return nil, swapErr
	}

	if hasNewSecret && m.onReload != nil {
		m.onReload(newSecretBytes)
	}
	return guardInfo, nil
}

func extractAndVerify(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	allowed := map[string]bool{
		dbArchiveEntry:       true,
		secretArchiveEntry:   true,
		manifestArchiveEntry: true,
	}

	extracted := make(map[string]bool)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupted tar archive: %w", err)
		}
		clean := filepath.Base(hdr.Name)
		if clean != hdr.Name || !allowed[clean] || hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("unexpected archive entry: %s", hdr.Name)
		}
		target := filepath.Join(destDir, clean)
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(tr, maxRestoreUploadBytes))
		_ = out.Close()
		if copyErr != nil {
			return copyErr
		}
		extracted[clean] = true
	}

	if !extracted[dbArchiveEntry] {
		return errors.New("backup archive missing database file")
	}

	// 若包含 manifest.json，强制校验全部文件 SHA256
	if extracted[manifestArchiveEntry] {
		raw, err := os.ReadFile(filepath.Join(destDir, manifestArchiveEntry))
		if err != nil {
			return err
		}
		var mf Manifest
		if err := json.Unmarshal(raw, &mf); err != nil {
			return fmt.Errorf("invalid manifest.json: %w", err)
		}
		for name, expectedHash := range mf.Files {
			if !allowed[name] || !extracted[name] {
				return fmt.Errorf("manifest references missing entry: %s", name)
			}
			gotHash, err := fileSHA256(filepath.Join(destDir, name))
			if err != nil {
				return err
			}
			if !strings.EqualFold(gotHash, expectedHash) {
				return fmt.Errorf("checksum mismatch for %s", name)
			}
		}
	}
	return nil
}

func verifySQLiteIntegrity(dbFile string) error {
	conn, err := sql.Open("sqlite", dbFile)
	if err != nil {
		return fmt.Errorf("open candidate sqlite: %w", err)
	}
	defer conn.Close()

	var result string
	if err := conn.QueryRow("PRAGMA integrity_check;").Scan(&result); err != nil {
		return fmt.Errorf("sqlite integrity_check error: %w", err)
	}
	if strings.ToLower(result) != "ok" {
		return fmt.Errorf("sqlite integrity_check failed: %s", result)
	}

	requiredTables := []string{"users", "devices", "sync_revisions", "audit_logs"}
	for _, tbl := range requiredTables {
		var name string
		err := conn.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name)
		if err != nil {
			return fmt.Errorf("backup sqlite missing required table: %s", tbl)
		}
	}
	return nil
}

// PruneAutoByDays 清理早于指定保留天数的自动定时备份（手动备份与还原前保护快照不受影响）。
func (m *Manager) PruneAutoByDays(retainDays int) (int, error) {
	if retainDays < 1 {
		retainDays = 10
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneAutoByDaysLocked(retainDays, time.Now())
}

func (m *Manager) pruneAutoByDaysLocked(retainDays int, now time.Time) (int, error) {
	entries, err := os.ReadDir(m.backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	cutoff := now.Add(-time.Duration(retainDays) * 24 * time.Hour)
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "myssh-auto-") || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		st, err := e.Info()
		if err != nil {
			continue
		}
		if st.ModTime().Before(cutoff) {
			if os.Remove(filepath.Join(m.backupDir, e.Name())) == nil {
				removed++
			}
		}
	}
	return removed, nil
}

func (m *Manager) pruneLocked() {
	list, err := m.listLocked()
	if err != nil {
		return
	}
	// 手动与还原前保护快照按最大份数上限清理；自动备份独立由按天保留策略管理
	var nonAuto []Info
	for _, item := range list {
		if item.Kind != "auto" {
			nonAuto = append(nonAuto, item)
		}
	}
	if len(nonAuto) <= m.maxBackups {
		return
	}
	for _, item := range nonAuto[m.maxBackups:] {
		_ = os.Remove(filepath.Join(m.backupDir, item.Filename))
	}
}

func addFileToTar(tw *tar.Writer, srcPath, entryName string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:    entryName,
		Mode:    0640,
		Size:    st.Size(),
		ModTime: st.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}
