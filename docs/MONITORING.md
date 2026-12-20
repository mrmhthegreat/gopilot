# GoPilot Monitoring Guide

GoPilot monitors your servers with two modes: **Agent-Based** and **Agent-Less**.

## Agent-Based mode (default)

- The Agent collects metrics every **10 seconds** (configurable, minimum 10s).
- Metrics: CPU %, RAM used/total + %, disk used/total + %, network up/down speed, uptime, load 1/5/15m, top 5 processes by CPU.
- CPU % and network speed are computed from deltas between two reads of `/proc/stat` and `/proc/net/dev`.
- If the Master is unreachable, the Agent **buffers metrics locally** and backfills on reconnection.

## Agent-Less mode

- SSH collection without installing anything on the target.
- One persistent SSH connection, one combined command.
- Minimum interval **30 seconds**.
- Pinned host key (TOFU).
- **Recommend a dedicated read-only SSH user**, stored in the vault.

## Settings

Per server, configure:
- Mode (agent / agentless)
- Interval (10s+ for agent, 30s+ for agentless)
- SSH credentials (agentless mode)
- Thresholds (CPU %, RAM %, disk %, load)
- Alert channels (email / Telegram)

## Storage and retention

Metrics are stored in a **separate metrics DB** (not the main DB) to isolate write load.

| Resolution | Retention |
|---|---|
| 10 seconds (raw) | 24 hours |
| 1 minute (downsampled) | 7 days |
| 5 minutes (downsampled) | 30 days |

Downsampling runs periodically: raw → 1min (average over 6 samples) → 5min (average over 5 samples).

## Alerts

### Server offline

After **3 missed heartbeats**, a "server offline" alert is triggered.

### Threshold alerts

Configure thresholds with a **"for duration"** rule:
- CPU > 90% for 5 minutes
- Disk > 85%
- RAM > 90%

Features:
- **Hysteresis** — alert doesn't flap on/off near the threshold.
- **Cooldown** — after firing, wait before re-firing.
- **Deduplication** — no duplicate unresolved alerts of the same type.
- **Site down** check — HTTP health check on your sites.

### Alert lifecycle

1. **Triggered** — condition met for the required duration.
2. **Acknowledged** — an admin acknowledges it (stops notifications).
3. **Resolved** — condition cleared, or manually resolved.

## Keep-Alive Check

A per-server toggle (OFF by default) that runs a lightweight job to nudge idle metrics, designed for cloud providers (e.g., Oracle Cloud Always Free) that reclaim idle instances.

- Runs every N hours (default 2) for a set number of minutes (default 10, **max 30**).
- Targets **25-30% TOTAL CPU** (never 100%).
- Runs at `nice 19` or under a cgroup CPU quota.
- Skips if real load is already above the target.
- Hard maximum runtime enforced.
- Stops immediately if the toggle is disabled or the Agent shuts down.

**Honest notice:** "This is a workaround, not an official Oracle feature. Rules can change. Use at your own risk. Upgrading to Pay-As-You-Go (staying within Always-Free limits) is Oracle's supported way to avoid reclamation."

## Logs

Live log streaming over WebSocket:
- Nginx access/error logs
- App logs
- System journal

Access via the Logs page (Admin/Developer).

## Audit journal

Every action is recorded in the hash-chained, append-only audit journal:
- Who, when, what, which server, source IP, result.
- Example: "Ali restarted site mysite.com on Server-1 at 2:30 PM"
- Tamper-evident (HMAC-keyed chain). Verify with `gopilot audit verify`.
