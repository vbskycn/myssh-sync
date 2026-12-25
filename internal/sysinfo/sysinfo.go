package sysinfo

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Snapshot struct {
	Arch           string  `json:"arch"`
	NumCPU         int     `json:"num_cpu"`
	DataDir        string  `json:"data_dir"`
	ProcMemMB      float64 `json:"proc_mem_mb"`
	Goroutines     int     `json:"goroutines"`
	UptimeSeconds  int64   `json:"uptime_seconds"`
	CPUPercent     float64 `json:"cpu_percent"`
	MemUsedMB      float64 `json:"mem_used_mb"`
	MemTotalMB     float64 `json:"mem_total_mb"`
	MemPercent     float64 `json:"mem_percent"`
	DiskUsedGB     float64 `json:"disk_used_gb"`
	DiskTotalGB    float64 `json:"disk_total_gb"`
	DiskPercent    float64 `json:"disk_percent"`
	Load1          float64 `json:"load1"`
	Load5          float64 `json:"load5"`
	Load15         float64 `json:"load15"`
	NetIface       string  `json:"net_iface"`
	NetRxMbps      float64 `json:"net_rx_mbps"`
	NetTxMbps      float64 `json:"net_tx_mbps"`
	NetBootRxBytes uint64  `json:"net_boot_rx_bytes"`
	NetBootTxBytes uint64  `json:"net_boot_tx_bytes"`
}

type Collector struct {
	startedAt time.Time
	dataDir   string

	mu            sync.Mutex
	lastCPUIdle   uint64
	lastCPUTotal  uint64
	lastCPUPct    float64
	lastNetTime   time.Time
	lastNetRx     uint64
	lastNetTx     uint64
	lastNetRxMbps float64
	lastNetTxMbps float64
}

func NewCollector(dataDir string) *Collector {
	c := &Collector{
		startedAt: time.Now(),
		dataDir:   dataDir,
	}
	c.sampleCPU()
	c.sampleNet()
	return c
}

func (c *Collector) Collect() Snapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	cpuPct := c.sampleCPU()
	memUsed, memTotal, memPct := readMemInfo()
	diskUsed, diskTotal, diskPct := readDiskInfo(c.dataDir)
	l1, l5, l15 := readLoadAvg()
	iface, rxMbps, txMbps, bootRx, bootTx := c.sampleNet()

	return Snapshot{
		Arch:           runtime.GOOS + "/" + runtime.GOARCH,
		NumCPU:         runtime.NumCPU(),
		DataDir:        c.dataDir,
		ProcMemMB:      float64(ms.Alloc) / (1024 * 1024),
		Goroutines:     runtime.NumGoroutine(),
		UptimeSeconds:  int64(time.Since(c.startedAt).Seconds()),
		CPUPercent:     cpuPct,
		MemUsedMB:      memUsed,
		MemTotalMB:     memTotal,
		MemPercent:     memPct,
		DiskUsedGB:     diskUsed,
		DiskTotalGB:    diskTotal,
		DiskPercent:    diskPct,
		Load1:          l1,
		Load5:          l5,
		Load15:         l15,
		NetIface:       iface,
		NetRxMbps:      rxMbps,
		NetTxMbps:      txMbps,
		NetBootRxBytes: bootRx,
		NetBootTxBytes: bootTx,
	}
}

func (c *Collector) sampleCPU() float64 {
	idle, total, ok := readProcStat()
	if !ok {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastCPUTotal > 0 && total > c.lastCPUTotal {
		dTotal := float64(total - c.lastCPUTotal)
		dIdle := float64(idle - c.lastCPUIdle)
		pct := (1.0 - dIdle/dTotal) * 100.0
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		c.lastCPUPct = pct
	}
	c.lastCPUIdle = idle
	c.lastCPUTotal = total
	return c.lastCPUPct
}

func readProcStat() (idle, total uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(sc.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return idle, total, total > 0
}

func readMemInfo() (usedMB, totalMB, pct float64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()
	var totalKB, availKB uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			availKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if totalKB == 0 {
		return 0, 0, 0
	}
	usedKB := totalKB - availKB
	totalMB = float64(totalKB) / 1024.0
	usedMB = float64(usedKB) / 1024.0
	pct = (float64(usedKB) / float64(totalKB)) * 100.0
	return usedMB, totalMB, pct
}

func readDiskInfo(path string) (usedGB, totalGB, pct float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 {
		return 0, 0, 0
	}
	total := float64(st.Blocks) * float64(st.Bsize)
	avail := float64(st.Bavail) * float64(st.Bsize)
	used := total - avail
	totalGB = total / (1024 * 1024 * 1024)
	usedGB = used / (1024 * 1024 * 1024)
	pct = (used / total) * 100.0
	return usedGB, totalGB, pct
}

func readLoadAvg() (l1, l5, l15 float64) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) >= 3 {
		l1, _ = strconv.ParseFloat(fields[0], 64)
		l5, _ = strconv.ParseFloat(fields[1], 64)
		l15, _ = strconv.ParseFloat(fields[2], 64)
	}
	return l1, l5, l15
}

func (c *Collector) sampleNet() (iface string, rxMbps, txMbps float64, bootRx, bootTx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return "unknown", 0, 0, 0, 0
	}
	defer f.Close()

	iface = "eth0"
	var maxBytes uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		if name == "lo" || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "docker") {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		bootRx += rx
		bootTx += tx
		if rx+tx >= maxBytes {
			maxBytes = rx + tx
			iface = name
		}
	}

	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastNetTime.IsZero() {
		dt := now.Sub(c.lastNetTime).Seconds()
		if dt >= 0.2 && bootRx >= c.lastNetRx && bootTx >= c.lastNetTx {
			c.lastNetRxMbps = (float64(bootRx-c.lastNetRx) * 8.0) / (dt * 1_000_000.0)
			c.lastNetTxMbps = (float64(bootTx-c.lastNetTx) * 8.0) / (dt * 1_000_000.0)
		}
	}
	c.lastNetTime = now
	c.lastNetRx = bootRx
	c.lastNetTx = bootTx
	return iface, c.lastNetRxMbps, c.lastNetTxMbps, bootRx, bootTx
}
