//go:build linux

package agent

// metrics_linux.go: real metric collectors for the "monitor.collect" typed
// action. Everything reads straight from /proc (and statfs(2) for disk), so
// the numbers the Master sees are the actual state of the machine the Agent
// runs on — no stubs, no constants.
//
// Design notes:
//   - CPU % needs a DELTA, so /proc/stat is sampled twice with a 250ms gap
//     and usage is computed from the busy/total counter deltas.
//   - Network needs a RATE, so the previous /proc/net/dev counters are kept
//     in package-level state (lastNetSample, guarded by a mutex); the first
//     call after start has no previous sample and reports 0 B/s.
//   - Disk uses statfs("/") — the mount point is the root filesystem "/".
//   - The pure parse helpers take the file CONTENT as a string (not a path)
//     so tests can feed fixed samples and stay deterministic. Only the thin
//     readProc* wrappers touch the real filesystem, through procRoot (which
//     tests point at a fixture directory).
//
// The response map keys are part of the wire contract with the Master
// (internal/monitor parses exactly these keys); do not rename them.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// procRoot is where the collectors read /proc files from. Production always
// uses the real /proc; tests override this with a fixture directory.
var procRoot = "/proc"

// metricSampleInterval is the pause between the two /proc/stat reads used to
// compute CPU usage. 250ms keeps monitor.collect fast enough for a 10s
// polling loop while giving the counters time to advance.
const metricSampleInterval = 250 * time.Millisecond

// diskMountPoint is the filesystem the disk usage numbers describe.
const diskMountPoint = "/"

// topProcLimit / topProcScanCap: return the top 5 processes by RSS, scanning
// at most 200 pids per collection (enough on managed servers, bounded work).
const (
	topProcLimit   = 5
	topProcScanCap = 200
)

// --- CPU (/proc/stat) ---

// parseProcStat parses /proc/stat content. It returns the aggregate counters
// (busy = total - idle - iowait, total = sum of all fields of the first
// "cpu " line) and the number of per-core "cpuN" lines.
func parseProcStat(content string) (busy, total uint64, cores int, err error) {
	found := false
	sc := bufio.NewScanner(strings.NewReader(content))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "cpu" && !found:
			// Aggregate line: cpu user nice system idle iowait irq softirq steal ...
			// field index:        1     2      3     4     5      6     7       8
			var idle uint64
			for i := 1; i < len(fields); i++ {
				v, perr := strconv.ParseUint(fields[i], 10, 64)
				if perr != nil {
					return 0, 0, 0, fmt.Errorf("parse /proc/stat field %d: %w", i, perr)
				}
				total += v
				if i == 4 || i == 5 { // idle + iowait count as non-busy
					idle += v
				}
			}
			busy = total - idle
			found = true
		case strings.HasPrefix(fields[0], "cpu") && fields[0] != "cpu":
			// Per-core line (cpu0, cpu1, ...). Count cores.
			if _, perr := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu")); perr == nil {
				cores++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, 0, fmt.Errorf("scan /proc/stat: %w", err)
	}
	if !found {
		return 0, 0, 0, errors.New("parse /proc/stat: no aggregate cpu line")
	}
	return busy, total, cores, nil
}

// cpuUsagePct computes CPU usage (0-100) from two aggregate stat samples:
// usage% = deltaBusy / deltaTotal * 100, which equals
// (1 - deltaIdle / deltaTotal) * 100. Returns 0 when the counters did not
// advance (deltaTotal == 0) or wrapped.
func cpuUsagePct(busy1, total1, busy2, total2 uint64) float64 {
	if total2 < total1 || busy2 < busy1 {
		return 0 // counters must be monotonically increasing
	}
	dTotal := total2 - total1
	dBusy := busy2 - busy1
	if dTotal == 0 {
		return 0
	}
	pct := float64(dBusy) / float64(dTotal) * 100
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

// --- Memory (/proc/meminfo) ---

// parseMemInfo parses /proc/meminfo content and returns MemTotal and
// MemAvailable in BYTES (the file reports kB). If MemAvailable is missing
// (very old kernels), falls back to MemFree.
func parseMemInfo(content string) (total, available uint64, err error) {
	var free uint64
	sawTotal, sawAvail := false, false
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, perr := strconv.ParseUint(fields[1], 10, 64)
		if perr != nil {
			continue // tolerate unknown lines
		}
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024 // kB -> bytes
			sawTotal = true
		case "MemAvailable:":
			available = v * 1024
			sawAvail = true
		case "MemFree:":
			free = v * 1024
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, fmt.Errorf("scan /proc/meminfo: %w", err)
	}
	if !sawTotal {
		return 0, 0, errors.New("parse /proc/meminfo: no MemTotal")
	}
	if !sawAvail {
		available = free
	}
	return total, available, nil
}

// --- Load average (/proc/loadavg) ---

// parseLoadAvg parses /proc/loadavg content ("load1 load5 load15 ...").
func parseLoadAvg(content string) (load1, load5, load15 float64, err error) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("parse /proc/loadavg: want 3 fields, got %d", len(fields))
	}
	if load1, err = strconv.ParseFloat(fields[0], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parse load1: %w", err)
	}
	if load5, err = strconv.ParseFloat(fields[1], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parse load5: %w", err)
	}
	if load15, err = strconv.ParseFloat(fields[2], 64); err != nil {
		return 0, 0, 0, fmt.Errorf("parse load15: %w", err)
	}
	return load1, load5, load15, nil
}

// --- Uptime (/proc/uptime) ---

// parseUptime parses /proc/uptime content ("seconds idle_seconds").
func parseUptime(content string) (float64, error) {
	fields := strings.Fields(content)
	if len(fields) < 1 {
		return 0, errors.New("parse /proc/uptime: empty")
	}
	up, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse /proc/uptime: %w", err)
	}
	return up, nil
}

// --- Network (/proc/net/dev) ---

// parseNetDev parses /proc/net/dev content and sums rx/tx BYTES across all
// interfaces EXCEPT the loopback device "lo" (loopback traffic is not
// external network activity).
func parseNetDev(content string) (rx, tx uint64, err error) {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		// Skip the two header lines ("Inter-|   Receive ..." / " face |...").
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 9 {
			continue // malformed line; skip rather than miscount
		}
		r, perr := strconv.ParseUint(fields[0], 10, 64) // rx bytes
		if perr != nil {
			continue
		}
		t, perr := strconv.ParseUint(fields[8], 10, 64) // tx bytes
		if perr != nil {
			continue
		}
		rx += r
		tx += t
	}
	if err := sc.Err(); err != nil {
		return 0, 0, fmt.Errorf("scan /proc/net/dev: %w", err)
	}
	return rx, tx, nil
}

// netSample is one /proc/net/dev counter reading with its timestamp.
type netSample struct {
	rx, tx uint64
	ts     time.Time
}

// Package-level state for turning byte counters into bytes/sec rates between
// successive monitor.collect calls.
var (
	lastNetMu     sync.Mutex
	lastNetSample netSample
)

// netRates converts the given cumulative byte counters into bytes/sec rates
// relative to the previous sample and stores this sample as the new baseline.
// The first call (no previous sample) returns 0, 0. Rates are non-negative;
// counter resets (interface removed, counter wrap) are clamped to 0.
func netRates(rx, tx uint64, now time.Time) (down, up float64) {
	lastNetMu.Lock()
	defer lastNetMu.Unlock()
	last := lastNetSample
	lastNetSample = netSample{rx: rx, tx: tx, ts: now}
	if last.ts.IsZero() {
		return 0, 0
	}
	dt := now.Sub(last.ts).Seconds()
	if dt <= 0 {
		return 0, 0
	}
	if rx > last.rx {
		down = float64(rx-last.rx) / dt
	}
	if tx > last.tx {
		up = float64(tx-last.tx) / dt
	}
	return down, up
}

// --- Top processes (/proc/<pid>/status) ---

// procSample is one process's identity and resident set size.
type procSample struct {
	pid  int
	name string
	rss  uint64 // bytes
}

// parseProcStatus parses a /proc/<pid>/status file's content, returning the
// process name (first "Name:" line) and VmRSS in bytes (0 when absent, i.e.
// kernel threads).
func parseProcStatus(content string) (name string, rss uint64) {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case name == "" && strings.HasPrefix(line, "Name:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		case strings.HasPrefix(line, "VmRSS:"):
			fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
			if len(fields) >= 1 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					rss = v * 1024 // kB -> bytes
				}
			}
		}
		if name != "" && rss > 0 {
			break // both found
		}
	}
	return name, rss
}

// selectTopProcs sorts samples by RSS descending and returns the top `limit`
// as response maps {pid, name, rss_bytes}.
func selectTopProcs(samples []procSample, limit int) []map[string]any {
	sort.SliceStable(samples, func(i, j int) bool { return samples[i].rss > samples[j].rss })
	out := make([]map[string]any, 0, limit)
	for i := 0; i < len(samples) && i < limit; i++ {
		out = append(out, map[string]any{
			"pid":       samples[i].pid,
			"name":      samples[i].name,
			"rss_bytes": samples[i].rss,
		})
	}
	return out
}

// collectProcSamples walks <procRoot>/<pid>/status for up to maxScan numeric
// pid directories and returns one procSample per readable process. Processes
// that disappear mid-read are skipped, not fatal.
func collectProcSamples(maxScan int) []procSample {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var out []procSample
	scanned := 0
	for _, ent := range entries {
		if scanned >= maxScan {
			break
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || !ent.IsDir() {
			continue // not a /proc/<pid> directory
		}
		scanned++
		data, rerr := os.ReadFile(procRoot + "/" + ent.Name() + "/status")
		if rerr != nil {
			continue // process exited between readdir and read
		}
		name, rss := parseProcStatus(string(data))
		out = append(out, procSample{pid: pid, name: name, rss: rss})
	}
	return out
}

// --- Disk (statfs) ---

// diskUsage returns used and total bytes for the given mount point via
// statfs(2): total = Blocks*Bsize, used = (Blocks-Bfree)*Bsize.
func diskUsage(mount string) (used, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mount, &st); err != nil {
		return 0, 0, fmt.Errorf("statfs %s: %w", mount, err)
	}
	bsize := uint64(st.Bsize)
	total = uint64(st.Blocks) * bsize
	free := uint64(st.Bfree) * bsize
	used = total - free
	return used, total, nil
}

// --- Orchestration ---

// readProcFile reads one file under procRoot.
func readProcFile(name string) (string, error) {
	b, err := os.ReadFile(procRoot + "/" + name)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	return string(b), nil
}

// collectMetrics reads the real system state and returns the monitor.collect
// response map. See the wire-contract comment at the top of this file: the
// keys are exactly what the Master's monitor service parses.
func collectMetrics(ctx context.Context) (map[string]any, error) {
	// CPU: two samples, delta between them.
	stat1, err := readProcFile("stat")
	if err != nil {
		return nil, err
	}
	busy1, total1, cores, err := parseProcStat(stat1)
	if err != nil {
		return nil, err
	}
	// Sleep between the samples, but stay cancellable: a cancelled command
	// (agent shutdown, master timeout) must not linger 250ms for nothing.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(metricSampleInterval):
	}
	stat2, err := readProcFile("stat")
	if err != nil {
		return nil, err
	}
	busy2, total2, _, err := parseProcStat(stat2)
	if err != nil {
		return nil, err
	}
	cpuPct := cpuUsagePct(busy1, total1, busy2, total2)

	// Memory.
	meminfo, err := readProcFile("meminfo")
	if err != nil {
		return nil, err
	}
	ramTotal, ramAvail, err := parseMemInfo(meminfo)
	if err != nil {
		return nil, err
	}
	ramUsed := uint64(0)
	if ramTotal > ramAvail {
		ramUsed = ramTotal - ramAvail
	}

	// Disk (root filesystem, mount point "/").
	diskUsed, diskTotal, err := diskUsage(diskMountPoint)
	if err != nil {
		return nil, err
	}

	// Network: cumulative counters -> bytes/sec vs the previous call.
	netdev, err := readProcFile("net/dev")
	if err != nil {
		return nil, err
	}
	rx, tx, err := parseNetDev(netdev)
	if err != nil {
		return nil, err
	}
	netDown, netUp := netRates(rx, tx, time.Now())

	// Load average.
	loadavg, err := readProcFile("loadavg")
	if err != nil {
		return nil, err
	}
	load1, load5, load15, err := parseLoadAvg(loadavg)
	if err != nil {
		return nil, err
	}

	// Uptime.
	uptimeContent, err := readProcFile("uptime")
	if err != nil {
		return nil, err
	}
	uptime, err := parseUptime(uptimeContent)
	if err != nil {
		return nil, err
	}

	// Top processes by RSS.
	top := selectTopProcs(collectProcSamples(topProcScanCap), topProcLimit)

	return map[string]any{
		"cpu_pct":    cpuPct,    // float64, 0-100
		"cores":      cores,     // int
		"ram_used":   ramUsed,   // uint64, bytes
		"ram_total":  ramTotal,  // uint64, bytes
		"disk_used":  diskUsed,  // uint64, bytes (mount point "/")
		"disk_total": diskTotal, // uint64, bytes
		"net_up":     netUp,     // float64, bytes/sec
		"net_down":   netDown,   // float64, bytes/sec
		"load1":      load1,     // float64
		"load5":      load5,     // float64
		"load15":     load15,    // float64
		"uptime":     uptime,    // float64, seconds
		"top":        top,       // []map[string]any {pid,name,rss_bytes}
	}, nil
}
