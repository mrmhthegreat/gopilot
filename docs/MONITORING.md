# Monitoring

The Master asks each Agent for metrics and stores them. Alerts work even when nobody has the web UI open.

## Turn it on

Open a server, then **Monitor**. Under **Settings**, turn on background collection and set the interval (10 seconds or more) and the limits.

| Metric | Limit you can set |
|---|---|
| CPU usage | yes |
| Memory usage | yes |
| Disk usage | yes |
| Network, load, uptime, top processes | shown only |

The page shows the last 24 hours. Samples are kept for seven days.

## Alerts

| Alert | When |
|---|---|
| Server offline | The Agent has been silent for 90 seconds |
| CPU, memory or disk high | A sample is above the limit |
| Certificate renewal failed | Let's Encrypt refused or could not reach the server |

An open alert is not repeated. It closes by itself when the value drops below the limit or the server comes back, and a new one opens if it happens again.

## Where alerts go

Every alert appears in the web UI. To receive them elsewhere too, fill in one or more channels under **Admin Settings, Alerts**:

| Channel | What you need |
|---|---|
| Slack | An incoming webhook URL |
| Telegram | A bot token and the chat ID |
| Email | An address, plus the SMTP settings on the same page |

## Keep-alive

Some providers reclaim free servers that look idle. Keep-alive runs a light job at a set interval to show activity. It is off by default, uses about 25 to 30 percent of the CPU for at most 30 minutes, and skips a run when the server is already busy.

This is a workaround, not something the providers offer. Their rules can change. Check them before you rely on it.
