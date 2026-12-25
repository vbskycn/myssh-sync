package logger

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Entry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// RotatingLogger 兼具文件按体积轮转防爆盘与内存倒序查询能力。
type RotatingLogger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	maxFiles int
	file     *os.File
	curSize  int64
	ring     []Entry
	maxRing  int
}

func New(path string, maxBytes int64, maxFiles, maxRing int) (*RotatingLogger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil, err
	}
	info, _ := f.Stat()
	var size int64
	if info != nil {
		size = info.Size()
	}
	return &RotatingLogger{
		path:     path,
		maxBytes: maxBytes,
		maxFiles: maxFiles,
		file:     f,
		curSize:  size,
		ring:     make([]Entry, 0, maxRing),
		maxRing:  maxRing,
	}, nil
}

func (l *RotatingLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func (l *RotatingLogger) Info(format string, args ...any) {
	l.write("INFO", fmt.Sprintf(format, args...))
}

func (l *RotatingLogger) Warn(format string, args ...any) {
	l.write("WARN", fmt.Sprintf(format, args...))
}

func (l *RotatingLogger) Error(format string, args ...any) {
	l.write("ERROR", fmt.Sprintf(format, args...))
}

func (l *RotatingLogger) write(level, msg string) {
	now := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("[%s] [%s] %s\n", now, level, msg)

	l.mu.Lock()
	defer l.mu.Unlock()

	_, _ = io.WriteString(os.Stdout, line)
	if l.file != nil {
		n, _ := l.file.WriteString(line)
		l.curSize += int64(n)
		if l.curSize >= l.maxBytes {
			l.rotateLocked()
		}
	}

	l.ring = append(l.ring, Entry{Time: now, Level: level, Message: msg})
	if len(l.ring) > l.maxRing {
		l.ring = l.ring[len(l.ring)-l.maxRing:]
	}
}

func (l *RotatingLogger) rotateLocked() {
	_ = l.file.Close()
	for i := l.maxFiles - 1; i >= 1; i-- {
		oldPath := fmt.Sprintf("%s.%d", l.path, i)
		newPath := fmt.Sprintf("%s.%d", l.path, i+1)
		_ = os.Rename(oldPath, newPath)
	}
	_ = os.Rename(l.path, l.path+".1")
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
	if err == nil {
		l.file = f
		l.curSize = 0
	}
}

// RecentReversed 返回倒序日志（最新在最顶部）。
func (l *RotatingLogger) RecentReversed(limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limit <= 0 || limit > len(l.ring) {
		limit = len(l.ring)
	}
	out := make([]Entry, 0, limit)
	for i := len(l.ring) - 1; i >= len(l.ring)-limit; i-- {
		out = append(out, l.ring[i])
	}
	return out
}
