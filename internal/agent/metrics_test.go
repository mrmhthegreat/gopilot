//go:build linux

package agent

// metrics_test.go: deterministic tests for the /proc collectors. The pure
// parse helpers take fixed content strings (not the live filesystem), and
// procRoot is redirected to a fixture directory for the proc-walking tests,
// so nothing here depends on the machine the tests run on.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const procStatSample = `cpu  74608 2520 24433 1117073 6176 4054 0 0 0 0
cpu0 18654 630 6113 279265 1543 1013 0 0 0 0
cpu1 18654 630 6113 279265 1543 1014 0 0 0 0
cpu2 18650 630 6112 279284 1545 1013 0 0 0 0
cpu3 18650 630 6113 279259 1545 1014 0 0 0 0
intr 1234567 0 0 0 0 0 0 0 0 0
ctxt 7654321
btime 1700000000
processes 98765
procs_running 1
procs_blocked 0
`

// procStatSample2 is sample 1 advanced by +1000 busy and +3000 idle ticks,
// i.e. exactly 25% CPU over the sampling window.
const procStatSample2 = `cpu  75608 2520 24433 1120073 6176 4054 0 0 0 0
cpu0 18654 630 6113 279265 1543 1013 0 0 0 0
cpu1 18654 630 6113 279265 1543 1014 0 0 0 0
cpu2 18650 630 6112 279284 1545 1013 0 0 0 0
cpu3 18650 630 6113 279259 1545 1014 0 0 0 0
`

const memInfoSample = `MemTotal:       16325660 kB
MemFree:         8444436 kB
MemAvailable:   12112800 kB
Buffers:          428524 kB
Cached:          3263888 kB
SwapCached:            0 kB
`

const netDevSample = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000000    500    0    0    0     0          0         0  1000000    500    0    0    0     0       0          0
  eth0: 7000       80     0    0    0     0          0         0     3000     40     0    0    0     0       0          0
  eth1: 500        10     0    0    0     0          0         0      200      5     0    0    0     0       0          0
`

// TestParseProcStat verifies the aggregate counters and core count.
func TestParseProcStat(t *testing.T) {
	busy, total, cores, err := parseProcStat(procStatSample)
	if err != nil {
		t.Fatalf("parseProcStat: %v", err)
	}
	// total = 74608+2520+24433+1117073+6176+4054 = 1228864
	if total != 1228864 {
		t.Errorf("total = %d, want 1228864", total)
	}
	// idle+iowait = 1117073+6176 = 1123249; busy = 1228864-1123249 = 105615
	if busy != 105615 {
		t.Errorf("busy = %d, want 105615", busy)
	}
	if cores != 4 {
		t.Errorf("cores = %d, want 4", cores)
	}
}

// TestParseProcStat_MissingAggregateLine verifies a bad input fails loudly.
func TestParseProcStat_MissingAggregateLine(t *testing.T) {
	if _, _, _, err := parseProcStat("intr 1\nctxt 2\n"); err == nil {
		t.Fatal("parseProcStat should fail without an aggregate cpu line")
	}
}

// TestCPUUsagePct verifies the delta math: 1000 busy ticks of 4000 total
// ticks is 25%.
func TestCPUUsagePct(t *testing.T) {
	busy1, total1 := uint64(105615), uint64(1228864)
	busy2, total2 := uint64(106615), uint64(1232864)
	if got := cpuUsagePct(busy1, total1, busy2, total2); got != 25 {
		t.Errorf("cpuUsagePct = %v, want 25", got)
	}
	// No counter advance -> 0%.
	if got := cpuUsagePct(100, 200, 100, 200); got != 0 {
		t.Errorf("cpuUsagePct with zero delta = %v, want 0", got)
	}
	// Wrapped/decreased counters (shouldn't happen) -> 0, not garbage.
	if got := cpuUsagePct(200, 300, 100, 250); got != 0 {
		t.Errorf("cpuUsagePct with wrapped counters = %v, want 0", got)
	}
	// Full busy -> 100%.
	if got := cpuUsagePct(100, 200, 200, 300); got != 100 {
		t.Errorf("cpuUsagePct fully busy = %v, want 100", got)
	}
}

// TestParseProcStat_DeltaBetweenTwoSamples ties parsing and delta math
// together over two fixed samples.
func TestParseProcStat_DeltaBetweenTwoSamples(t *testing.T) {
	busy1, total1, _, err := parseProcStat(procStatSample)
	if err != nil {
		t.Fatalf("sample1: %v", err)
	}
	busy2, total2, _, err := parseProcStat(procStatSample2)
	if err != nil {
		t.Fatalf("sample2: %v", err)
	}
	if got := cpuUsagePct(busy1, total1, busy2, total2); got != 25 {
		t.Errorf("usage over two samples = %v, want 25", got)
	}
}

// TestParseMemInfo verifies MemTotal/MemAvailable parsing (kB -> bytes) and
// the MemAvailable fallback to MemFree.
func TestParseMemInfo(t *testing.T) {
	total, available, err := parseMemInfo(memInfoSample)
	if err != nil {
		t.Fatalf("parseMemInfo: %v", err)
	}
	if total != 16325660*1024 {
		t.Errorf("total = %d, want %d", total, 16325660*1024)
	}
	if available != 12112800*1024 {
		t.Errorf("available = %d, want %d", available, 12112800*1024)
	}
	// No MemAvailable line: fall back to MemFree.
	noAvail := "MemTotal: 100 kB\nMemFree: 40 kB\n"
	_, avail, err := parseMemInfo(noAvail)
	if err != nil {
		t.Fatalf("parseMemInfo (no MemAvailable): %v", err)
	}
	if avail != 40*1024 {
		t.Errorf("fallback available = %d, want %d", avail, 40*1024)
	}
	// No MemTotal at all: error.
	if _, _, err := parseMemInfo("MemFree: 1 kB\n"); err == nil {
		t.Error("parseMemInfo should fail without MemTotal")
	}
}

// TestParseLoadAvg verifies loadavg parsing.
func TestParseLoadAvg(t *testing.T) {
	l1, l5, l15, err := parseLoadAvg("0.36 0.45 0.31 1/585 12345")
	if err != nil {
		t.Fatalf("parseLoadAvg: %v", err)
	}
	if l1 != 0.36 || l5 != 0.45 || l15 != 0.31 {
		t.Errorf("loads = %v %v %v, want 0.36 0.45 0.31", l1, l5, l15)
	}
	if _, _, _, err := parseLoadAvg("0.36 0.45"); err == nil {
		t.Error("parseLoadAvg should fail with fewer than 3 fields")
	}
}

// TestParseUptime verifies uptime parsing.
func TestParseUptime(t *testing.T) {
	up, err := parseUptime("8166.83 32667.11")
	if err != nil {
		t.Fatalf("parseUptime: %v", err)
	}
	if up < 8166.82 || up > 8166.84 {
		t.Errorf("uptime = %v, want 8166.83", up)
	}
	if _, err := parseUptime(""); err == nil {
		t.Error("parseUptime should fail on empty input")
	}
}

// TestParseNetDev verifies the interface sum and the lo exclusion.
func TestParseNetDev(t *testing.T) {
	rx, tx, err := parseNetDev(netDevSample)
	if err != nil {
		t.Fatalf("parseNetDev: %v", err)
	}
	// lo (1MB each direction) must be excluded: rx 7000+500, tx 3000+200.
	if rx != 7500 {
		t.Errorf("rx = %d, want 7500", rx)
	}
	if tx != 3200 {
		t.Errorf("tx = %d, want 3200", tx)
	}
}

// TestNetRates verifies the bytes/sec rate math between two samples and the
// zero-rate first call.
func TestNetRates(t *testing.T) {
	t0 := time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)

	// First call: no previous sample -> zero rates, sample stored.
	lastNetMu.Lock()
	lastNetSample = netSample{}
	lastNetMu.Unlock()
	if down, up := netRates(100, 50, t0); down != 0 || up != 0 {
		t.Errorf("first call rates = (%v, %v), want (0, 0)", down, up)
	}

	// Second call 10s later: +200 rx, +100 tx -> 20 B/s down, 10 B/s up.
	t1 := t0.Add(10 * time.Second)
	down, up := netRates(300, 150, t1)
	if down != 20 {
		t.Errorf("down = %v, want 20", down)
	}
	if up != 10 {
		t.Errorf("up = %v, want 10", up)
	}

	// Counter reset (interface removed/re-added): rates clamp to 0, baseline
	// is re-established rather than producing a negative rate.
	down, up = netRates(50, 20, t1.Add(10*time.Second))
	if down != 0 || up != 0 {
		t.Errorf("counter reset rates = (%v, %v), want (0, 0)", down, up)
	}

	// Zero elapsed time: no division by zero, rates 0.
	lastNetMu.Lock()
	lastNetSample = netSample{rx: 100, tx: 100, ts: t0}
	lastNetMu.Unlock()
	if down, up := netRates(200, 200, t0); down != 0 || up != 0 {
		t.Errorf("zero-dt rates = (%v, %v), want (0, 0)", down, up)
	}

	// Leave the shared state clean for other tests.
	lastNetMu.Lock()
	lastNetSample = netSample{}
	lastNetMu.Unlock()
}

// TestParseProcStatus verifies Name + VmRSS extraction (kB -> bytes).
func TestParseProcStatus(t *testing.T) {
	status := "Name:\tnginx\nState:\tS (sleeping)\nTgid:\t100\nPid:\t100\nPPid:\t1\n" +
		"Uid:\t999\t999\t999\t999\nGid:\t999\t999\t999\t999\n" +
		"VmPeak:\t  200000 kB\nVmSize:\t  150000 kB\nVmRSS:\t   12345 kB\nThreads:\t3\n"
	name, rss := parseProcStatus(status)
	if name != "nginx" {
		t.Errorf("name = %q, want nginx", name)
	}
	if rss != 12345*1024 {
		t.Errorf("rss = %d, want %d", rss, 12345*1024)
	}
	// Kernel threads have no VmRSS -> 0.
	name, rss = parseProcStatus("Name:\tkworker/0:1\nState:\tI\nPid:\t9\n")
	if name != "kworker/0:1" || rss != 0 {
		t.Errorf("kernel thread = (%q, %d), want (kworker/0:1, 0)", name, rss)
	}
}

// TestSelectTopProcs verifies ordering and the limit.
func TestSelectTopProcs(t *testing.T) {
	samples := []procSample{
		{pid: 1, name: "a", rss: 100},
		{pid: 2, name: "b", rss: 500},
		{pid: 3, name: "c", rss: 300},
	}
	top := selectTopProcs(samples, 2)
	if len(top) != 2 {
		t.Fatalf("len(top) = %d, want 2", len(top))
	}
	if top[0]["pid"] != 2 || top[0]["rss_bytes"] != uint64(500) {
		t.Errorf("top[0] = %v, want pid 2 rss 500", top[0])
	}
	if top[1]["pid"] != 3 || top[1]["rss_bytes"] != uint64(300) {
		t.Errorf("top[1] = %v, want pid 3 rss 300", top[1])
	}
	if top[0]["name"] != "b" {
		t.Errorf("top[0].name = %v, want b", top[0]["name"])
	}
}

// TestCollectProcSamples_FixtureDir verifies the /proc walk against a fixture
// directory (via procRoot), including the scan cap.
func TestCollectProcSamples_FixtureDir(t *testing.T) {
	dir := t.TempDir()
	procs := map[string]string{
		"101": "Name:\tnginx\nVmRSS:\t   5000 kB\n",
		"102": "Name:\tpostgres\nVmRSS:\t   9000 kB\n",
		"103": "Name:\tsshd\nVmRSS:\t   1000 kB\n",
	}
	for pid, status := range procs {
		if err := os.MkdirAll(filepath.Join(dir, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, pid, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Non-pid entries must be ignored.
	if err := os.WriteFile(filepath.Join(dir, "uptime"), []byte("1.0 1.0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "acpi"), 0o755); err != nil {
		t.Fatal(err)
	}

	orig := procRoot
	procRoot = dir
	defer func() { procRoot = orig }()

	samples := collectProcSamples(200)
	if len(samples) != 3 {
		t.Fatalf("got %d samples, want 3: %+v", len(samples), samples)
	}
	top := selectTopProcs(samples, 2)
	if len(top) != 2 {
		t.Fatalf("len(top) = %d, want 2", len(top))
	}
	if top[0]["name"] != "postgres" || top[0]["rss_bytes"] != uint64(9000*1024) {
		t.Errorf("top[0] = %v, want postgres with 9000 kB RSS", top[0])
	}

	// Scan cap: only the first 2 numeric dirs (in readdir order — sort the
	// input to be deterministic) are visited. 3 pids exist; cap at 2.
	samples = collectProcSamples(2)
	if len(samples) != 2 {
		t.Errorf("scan cap: got %d samples, want 2", len(samples))
	}
}

// TestMonitorCollect_RealProc runs the full action against the real /proc on
// this (Linux) test machine and asserts the wire-contract keys and sane
// value ranges. It is the only test that touches the live /proc.
func TestMonitorCollect_RealProc(t *testing.T) {
	e := testExecutor()
	res, err := e.Execute(context.Background(), "monitor.collect", map[string]any{})
	if err != nil {
		t.Fatalf("monitor.collect: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("result is %T, want map[string]any", res)
	}
	// Every wire-contract key must be present.
	for _, key := range []string{
		"cpu_pct", "cores", "ram_used", "ram_total", "disk_used", "disk_total",
		"net_up", "net_down", "load1", "load5", "load15", "uptime", "top",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing key %q in response", key)
		}
	}
	cpu, ok := m["cpu_pct"].(float64)
	if !ok || cpu < 0 || cpu > 100 {
		t.Errorf("cpu_pct = %v (%T), want float64 in [0,100]", m["cpu_pct"], m["cpu_pct"])
	}
	if cores, ok := m["cores"].(int); !ok || cores < 1 {
		t.Errorf("cores = %v (%T), want int >= 1", m["cores"], m["cores"])
	}
	if rt, ok := m["ram_total"].(uint64); !ok || rt == 0 {
		t.Errorf("ram_total = %v (%T), want uint64 > 0", m["ram_total"], m["ram_total"])
	}
	if dt, ok := m["disk_total"].(uint64); !ok || dt == 0 {
		t.Errorf("disk_total = %v (%T), want uint64 > 0", m["disk_total"], m["disk_total"])
	}
	if up, ok := m["uptime"].(float64); !ok || up <= 0 {
		t.Errorf("uptime = %v (%T), want float64 > 0", m["uptime"], m["uptime"])
	}
	for _, key := range []string{"net_up", "net_down", "load1", "load5", "load15"} {
		if v, ok := m[key].(float64); !ok || v < 0 {
			t.Errorf("%s = %v (%T), want non-negative float64", key, m[key], m[key])
		}
	}
	top, ok := m["top"].([]map[string]any)
	if !ok {
		t.Fatalf("top = %T, want []map[string]any", m["top"])
	}
	if len(top) > topProcLimit {
		t.Errorf("len(top) = %d, want <= %d", len(top), topProcLimit)
	}
	for _, p := range top {
		for _, key := range []string{"pid", "name", "rss_bytes"} {
			if _, ok := p[key]; !ok {
				t.Errorf("top process entry missing %q: %v", key, p)
			}
		}
	}
}

// TestKeepaliveRun_CancelledContext verifies the duty-cycle loop stops
// immediately when the context is already cancelled (agent shutdown / master
// abort / toggle disabled) instead of burning for the whole duration.
func TestKeepaliveRun_CancelledContext(t *testing.T) {
	e := testExecutor()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancelled before the job starts
	start := time.Now()
	res, err := e.Execute(ctx, "keepalive.run", map[string]any{
		"duration_minutes": 30, "target_cpu_pct": 25,
	})
	if err != nil {
		t.Fatalf("keepalive.run: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("cancelled run took %v, want immediate return", elapsed)
	}
	m, ok := res.(map[string]any)
	if !ok || m["ok"] != true {
		t.Fatalf("result = %v, want ok=true", res)
	}
	if w, ok := m["windows"].(int); !ok || w != 0 {
		t.Errorf("windows = %v (%T), want 0 (cancelled before any burn)", m["windows"], m["windows"])
	}
}
