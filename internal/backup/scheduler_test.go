package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vbskycn/myssh-sync/internal/db"
)

func TestParseCronAndDefaultDaily0330(t *testing.T) {
	spec, err := ParseCron(DefaultAutoCron)
	if err != nil {
		t.Fatalf("ParseCron default failed: %v", err)
	}
	loc := time.FixedZone("Asia/Shanghai", 8*3600)

	// 03:29 的下一次应为当天 03:30
	before := time.Date(2026, 12, 23, 3, 29, 0, 0, loc)
	next := spec.Next(before)
	want := time.Date(2026, 12, 23, 3, 30, 0, 0, loc)
	if !next.Equal(want) {
		t.Fatalf("Next(%v) = %v, want %v", before, next, want)
	}

	// 03:30 的下一次应为次日 03:30
	at := time.Date(2026, 12, 23, 3, 30, 0, 0, loc)
	next2 := spec.Next(at)
	want2 := time.Date(2026, 12, 24, 3, 30, 0, 0, loc)
	if !next2.Equal(want2) {
		t.Fatalf("Next(%v) = %v, want %v", at, next2, want2)
	}

	// 验证步长与周几表达式
	specStep, err := ParseCron("*/15 2-4 * * 1,3,5")
	if err != nil {
		t.Fatalf("ParseCron step failed: %v", err)
	}
	// 2026-12-23 是周三
	if !specStep.Matches(time.Date(2026, 12, 23, 2, 15, 0, 0, loc)) {
		t.Fatal("expected Wednesday 02:15 to match")
	}
	if specStep.Matches(time.Date(2026, 12, 24, 2, 15, 0, 0, loc)) {
		t.Fatal("expected Thursday 02:15 not to match")
	}

	if _, err := ParseCron("invalid cron"); err == nil {
		t.Fatal("expected invalid cron to error")
	}
}

func TestPruneAutoByDaysRetains10DaysAndKeepsManual(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(backupDir, 0750); err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	mgr := NewManager(tmp, backupDir, 20, database, nil)
	now := time.Now()

	oldAuto := filepath.Join(backupDir, "myssh-auto-20261201-033000.tar.gz")
	recentAuto := filepath.Join(backupDir, "myssh-auto-20261220-033000.tar.gz")
	oldManual := filepath.Join(backupDir, "myssh-backup-20261101-120000.tar.gz")

	for _, p := range []string{oldAuto, recentAuto, oldManual} {
		if err := os.WriteFile(p, []byte("stub"), 0640); err != nil {
			t.Fatal(err)
		}
	}
	// 12 天前的自动备份应被清理，3 天前的自动备份与 30 天前的手动备份应保留
	_ = os.Chtimes(oldAuto, now.Add(-12*24*time.Hour), now.Add(-12*24*time.Hour))
	_ = os.Chtimes(recentAuto, now.Add(-3*24*time.Hour), now.Add(-3*24*time.Hour))
	_ = os.Chtimes(oldManual, now.Add(-30*24*time.Hour), now.Add(-30*24*time.Hour))

	removed, err := mgr.PruneAutoByDays(10)
	if err != nil {
		t.Fatalf("PruneAutoByDays failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if _, err := os.Stat(oldAuto); !os.IsNotExist(err) {
		t.Fatal("expected old auto backup to be removed")
	}
	if _, err := os.Stat(recentAuto); err != nil {
		t.Fatal("expected recent auto backup to remain")
	}
	if _, err := os.Stat(oldManual); err != nil {
		t.Fatal("expected manual backup to remain untouched")
	}
}

func TestSchedulerDefaultsAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	database, err := db.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	mgr := NewManager(tmp, filepath.Join(tmp, "backups"), 20, database, nil)
	sched := NewScheduler(mgr, database, nil)

	cfg := sched.GetConfig()
	if !cfg.Enabled || cfg.Cron != "30 3 * * *" || cfg.RetainDays != 10 {
		t.Fatalf("unexpected default schedule: %+v", cfg)
	}

	updated, err := sched.UpdateConfig(true, "0 4 * * 0", 14)
	if err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	if updated.Cron != "0 4 * * 0" || updated.RetainDays != 14 {
		t.Fatalf("unexpected updated schedule: %+v", updated)
	}

	// 模拟重启重新加载配置
	sched2 := NewScheduler(mgr, database, nil)
	cfg2 := sched2.GetConfig()
	if !cfg2.Enabled || cfg2.Cron != "0 4 * * 0" || cfg2.RetainDays != 14 {
		t.Fatalf("expected persisted config after reload, got: %+v", cfg2)
	}
}
