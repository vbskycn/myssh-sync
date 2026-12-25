package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vbskycn/myssh-sync/internal/db"
	"github.com/vbskycn/myssh-sync/internal/logger"
)

const (
	scheduleSettingKey = "auto_backup_schedule"
	DefaultAutoCron    = "30 3 * * *" // 默认每天凌晨 03:30 自动备份
	DefaultRetainDays  = 10           // 默认保留最近 10 天自动备份
)

type ScheduleConfig struct {
	Enabled    bool   `json:"enabled"`
	Cron       string `json:"cron"`
	RetainDays int    `json:"retain_days"`
	Timezone   string `json:"timezone"`
	NextRunAt  string `json:"next_run_at,omitempty"`
	LastRunAt  string `json:"last_run_at,omitempty"`
	LastStatus string `json:"last_status,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

type persistedSchedule struct {
	Enabled    bool   `json:"enabled"`
	Cron       string `json:"cron"`
	RetainDays int    `json:"retain_days"`
}

// CronSpec 为标准 5 段 Cron 表达式解析结果（分 时 日 月 周）。
type CronSpec struct {
	minute [60]bool
	hour   [24]bool
	dom    [32]bool // 1..31
	month  [13]bool // 1..12
	dow    [7]bool  // 0..6 (0 = Sunday)
	domAny bool
	dowAny bool
}

func ParseCron(expr string) (*CronSpec, error) {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return nil, errors.New("Cron 表达式必须为标准 5 段格式（分 时 日 月 周）")
	}
	spec := &CronSpec{
		domAny: fields[2] == "*",
		dowAny: fields[4] == "*",
	}
	if err := parseCronField(fields[0], 0, 59, spec.minute[:], false); err != nil {
		return nil, fmt.Errorf("分钟字段无效: %w", err)
	}
	if err := parseCronField(fields[1], 0, 23, spec.hour[:], false); err != nil {
		return nil, fmt.Errorf("小时字段无效: %w", err)
	}
	if err := parseCronField(fields[2], 1, 31, spec.dom[:], false); err != nil {
		return nil, fmt.Errorf("日期字段无效: %w", err)
	}
	if err := parseCronField(fields[3], 1, 12, spec.month[:], false); err != nil {
		return nil, fmt.Errorf("月份字段无效: %w", err)
	}
	if err := parseCronField(fields[4], 0, 7, spec.dow[:], true); err != nil {
		return nil, fmt.Errorf("星期字段无效: %w", err)
	}
	return spec, nil
}

func parseCronField(field string, minVal, maxVal int, target []bool, wrapSunday bool) error {
	parts := strings.Split(field, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return errors.New("包含空项")
		}
		step := 1
		rangePart := part
		if strings.Contains(part, "/") {
			seg := strings.Split(part, "/")
			if len(seg) != 2 {
				return fmt.Errorf("非法步长 %q", part)
			}
			rangePart = seg[0]
			s, err := strconv.Atoi(seg[1])
			if err != nil || s <= 0 {
				return fmt.Errorf("非法步长值 %q", seg[1])
			}
			step = s
		}
		var start, end int
		switch {
		case rangePart == "*":
			start = minVal
			end = maxVal
			if wrapSunday && end == 7 {
				end = 6
			}
		case strings.Contains(rangePart, "-"):
			bounds := strings.Split(rangePart, "-")
			if len(bounds) != 2 {
				return fmt.Errorf("非法范围 %q", rangePart)
			}
			a, err1 := strconv.Atoi(bounds[0])
			b, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || a < minVal || b > maxVal || a > b {
				return fmt.Errorf("范围越界 %q", rangePart)
			}
			start, end = a, b
		default:
			v, err := strconv.Atoi(rangePart)
			if err != nil || v < minVal || v > maxVal {
				return fmt.Errorf("数值越界 %q", rangePart)
			}
			start = v
			if strings.Contains(part, "/") {
				end = maxVal
				if wrapSunday && end == 7 {
					end = 6
				}
			} else {
				end = v
			}
		}
		for v := start; v <= end; v += step {
			idx := v
			if wrapSunday && idx == 7 {
				idx = 0
			}
			target[idx] = true
		}
	}
	return nil
}

func (c *CronSpec) Matches(t time.Time) bool {
	if !c.minute[t.Minute()] || !c.hour[t.Hour()] || !c.month[int(t.Month())] {
		return false
	}
	domMatch := c.dom[t.Day()]
	dowMatch := c.dow[int(t.Weekday())]
	// 标准 Vixie Cron 语义：若日期与星期均非通配，则满足其一即可；否则需同时满足
	if !c.domAny && !c.dowAny {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

// Next 计算晚于 after 的下一次触发时间（精确到分钟）。
func (c *CronSpec) Next(after time.Time) time.Time {
	cur := after.Truncate(time.Minute).Add(time.Minute)
	limit := cur.Add(366 * 24 * time.Hour)
	for !cur.After(limit) {
		if !c.month[int(cur.Month())] {
			cur = time.Date(cur.Year(), cur.Month()+1, 1, 0, 0, 0, 0, cur.Location())
			continue
		}
		if !(c.dom[cur.Day()] && c.dow[int(cur.Weekday())] || (!c.domAny && !c.dowAny && (c.dom[cur.Day()] || c.dow[int(cur.Weekday())]))) {
			cur = time.Date(cur.Year(), cur.Month(), cur.Day()+1, 0, 0, 0, 0, cur.Location())
			continue
		}
		if !c.hour[cur.Hour()] {
			cur = cur.Add(time.Hour).Truncate(time.Hour)
			continue
		}
		if c.Matches(cur) {
			return cur
		}
		cur = cur.Add(time.Minute)
	}
	return time.Time{}
}

func resolveLocation() (*time.Location, string) {
	tz := strings.TrimSpace(os.Getenv("TZ"))
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	if loc, err := time.LoadLocation(tz); err == nil {
		return loc, tz
	}
	if tz == "Asia/Shanghai" {
		return time.FixedZone("Asia/Shanghai", 8*3600), tz
	}
	return time.Local, time.Local.String()
}

type Scheduler struct {
	mu      sync.Mutex
	mgr     *Manager
	db      *db.DB
	log     *logger.RotatingLogger
	loc     *time.Location
	tzName  string
	enabled bool
	cronStr string
	spec    *CronSpec
	retain  int

	lastMinute string
	lastRunAt  string
	lastStatus string
	lastError  string
}

func NewScheduler(mgr *Manager, database *db.DB, rotLog *logger.RotatingLogger) *Scheduler {
	loc, tzName := resolveLocation()
	defaultSpec, _ := ParseCron(DefaultAutoCron)
	s := &Scheduler{
		mgr:     mgr,
		db:      database,
		log:     rotLog,
		loc:     loc,
		tzName:  tzName,
		enabled: true,
		cronStr: DefaultAutoCron,
		spec:    defaultSpec,
		retain:  DefaultRetainDays,
	}
	s.loadFromDB()
	return s
}

func (s *Scheduler) loadFromDB() {
	if s.db == nil {
		return
	}
	raw, ok, err := s.db.GetSetting(scheduleSettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	var saved persistedSchedule
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		return
	}
	if saved.RetainDays < 1 || saved.RetainDays > 365 {
		saved.RetainDays = DefaultRetainDays
	}
	cronExpr := strings.TrimSpace(saved.Cron)
	if cronExpr == "" {
		cronExpr = DefaultAutoCron
	}
	spec, err := ParseCron(cronExpr)
	if err != nil {
		return
	}
	s.enabled = saved.Enabled
	s.cronStr = cronExpr
	s.spec = spec
	s.retain = saved.RetainDays
}

func (s *Scheduler) GetConfig() ScheduleConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := ScheduleConfig{
		Enabled:    s.enabled,
		Cron:       s.cronStr,
		RetainDays: s.retain,
		Timezone:   s.tzName,
		LastRunAt:  s.lastRunAt,
		LastStatus: s.lastStatus,
		LastError:  s.lastError,
	}
	if s.enabled && s.spec != nil {
		next := s.spec.Next(time.Now().In(s.loc))
		if !next.IsZero() {
			cfg.NextRunAt = next.Format(time.RFC3339)
		}
	}
	return cfg
}

func (s *Scheduler) UpdateConfig(enabled bool, cronExpr string, retainDays int) (ScheduleConfig, error) {
	cronExpr = strings.TrimSpace(cronExpr)
	if cronExpr == "" {
		cronExpr = DefaultAutoCron
	}
	spec, err := ParseCron(cronExpr)
	if err != nil {
		return ScheduleConfig{}, err
	}
	if retainDays < 1 || retainDays > 365 {
		return ScheduleConfig{}, errors.New("保留天数必须在 1 到 365 天之间")
	}

	payload, err := json.Marshal(persistedSchedule{
		Enabled:    enabled,
		Cron:       cronExpr,
		RetainDays: retainDays,
	})
	if err != nil {
		return ScheduleConfig{}, err
	}
	if s.db != nil {
		if err := s.db.SetSetting(scheduleSettingKey, string(payload)); err != nil {
			return ScheduleConfig{}, fmt.Errorf("保存自动备份配置失败: %w", err)
		}
	}

	s.mu.Lock()
	s.enabled = enabled
	s.cronStr = cronExpr
	s.spec = spec
	s.retain = retainDays
	s.mu.Unlock()

	if s.log != nil {
		s.log.Info("已更新自动定时备份策略: enabled=%v cron=%q retain_days=%d tz=%s", enabled, cronExpr, retainDays, s.tzName)
	}
	return s.GetConfig(), nil
}

// Start 启动后台定时备份循环，直至 ctx 取消。
func (s *Scheduler) Start(ctx context.Context) {
	if s.log != nil {
		cfg := s.GetConfig()
		if cfg.Enabled {
			s.log.Info("自动定时备份调度器已启动: cron=%q retain_days=%d tz=%s next=%s", cfg.Cron, cfg.RetainDays, cfg.Timezone, cfg.NextRunAt)
		} else {
			s.log.Info("自动定时备份调度器已就绪（当前为仅手动模式）")
		}
	}

	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.tick(now.In(s.loc))
			}
		}
	}()
}

func (s *Scheduler) tick(now time.Time) {
	s.mu.Lock()
	if !s.enabled || s.spec == nil {
		s.mu.Unlock()
		return
	}
	minuteKey := now.Format("200601021504")
	if minuteKey == s.lastMinute || !s.spec.Matches(now) {
		s.mu.Unlock()
		return
	}
	s.lastMinute = minuteKey
	retainDays := s.retain
	s.mu.Unlock()

	s.executeBackup(retainDays)
}

func (s *Scheduler) executeBackup(retainDays int) {
	info, err := s.mgr.Create("auto", "scheduled auto backup")
	runAt := time.Now().UTC().Format(time.RFC3339)

	if err != nil {
		s.mu.Lock()
		s.lastRunAt = runAt
		s.lastStatus = "failed"
		s.lastError = err.Error()
		s.mu.Unlock()
		if s.log != nil {
			s.log.Error("自动定时备份失败: %v", err)
		}
		return
	}

	pruned, pruneErr := s.mgr.PruneAutoByDays(retainDays)
	if pruneErr != nil && s.log != nil {
		s.log.Warn("清理过期自动备份失败: %v", pruneErr)
	}
	// 低峰自动备份完成后顺带整理 WAL 与回收空闲页，控制 SQLite 磁盘体积
	if s.db != nil {
		if compactErr := s.db.Compact(); compactErr != nil && s.log != nil {
			s.log.Warn("自动备份后整理数据库空间失败: %v", compactErr)
		}
	}

	s.mu.Lock()
	s.lastRunAt = runAt
	s.lastStatus = "ok"
	s.lastError = ""
	s.mu.Unlock()

	if s.db != nil {
		s.db.AddAuditLog(
			"system",
			"system",
			"backup_auto",
			info.Filename,
			"127.0.0.1",
			"scheduler",
			fmt.Sprintf("size=%d retain_days=%d pruned=%d", info.Size, retainDays, pruned),
		)
	}
	if s.log != nil {
		s.log.Info("自动定时备份完成: file=%s size=%d retain_days=%d pruned=%d", info.Filename, info.Size, retainDays, pruned)
	}
}
