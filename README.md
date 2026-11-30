# 👤 Signup and report monitor

A small Python daemon that forwards Mastodon admin webhook events into a Matrix
room, so moderators see new signups and reports as they happen. New signups can
be enriched with an offline GeoIP lookup and an AI bot/spam risk verdict, and
(optionally) approved or rejected straight from Matrix with an emoji reaction.

## Architecture

```mermaid
flowchart TB
    mastodon[(mementomori.social)] -->|admin webhook| listener
    subgraph host [Chat server]
        listener[signup-report-monitor<br/>webhook listener]
        checks[Reputation checks<br/>blocklists, StopForumSpam,<br/>domain age, website]
        ai[Claude Code<br/>reads the rules,<br/>digs into the site]
        worker[Reaction worker]
        listener --> checks --> ai
    end
    sources[(DNS blocklists<br/>and abuse APIs)] --> checks
    web[(Websites and<br/>web search)] --> ai
    listener -->|signup and report cards| room[Admins room in Matrix]
    ai -->|verdict edited in,<br/>Finnish thread reply| room
    room -->|approve, reject<br/>or resolve emoji| worker
    worker -->|admin API| mastodon
```

Stack: **Python 3, no Docker.** The core forwarder uses only the standard
library. GeoIP needs `maxminddb`; the AI verdict shells out to the `claude` CLI.
It runs as a normal systemd service under an ordinary user account (so the
`claude` login is available to it).

## Handled events

- `account.created` -> signup card (username, email, language, reason for
  joining, optional GeoIP + AI verdict, link to pending accounts)
- `report.created`  -> report card (reported account, category, reporter,
  comment, link to the report)

## Layout

- `signup_report_monitor/` - the package
  - `config.py` - .env loader (stdlib, real env vars win)
  - `matrix.py` - minimal Matrix client (send / edit / react / sync)
  - `mastodon.py` - X-Hub-Signature verification + admin approve/reject
  - `messages.py` - webhook payload -> Matrix message (plain + HTML)
  - `geoip.py` - offline City/ASN mmdb lookup (graceful no-op if unavailable)
  - `reputation.py` - abuse and reputation checks run before the AI
  - `analyser.py` - AI bot/spam verdict via the claude CLI
  - `store.py` - sqlite map event_id -> account/report id (for reactions)
  - `app.py` - webhook HTTP server + event processing
  - `worker.py` - Matrix sync loop for emoji approve/reject
  - `__main__.py` - entry point
- `signup-report-monitor.service` - systemd unit (runs as user `rolle`)
- `.env.example` - documented config template

## Install

```bash
git clone <repo> /home/rolle/signup-report-monitor
cd /home/rolle/signup-report-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt      # GeoIP and DNS checks
cp .env.example .env                            # then edit .env
sudo mkdir -p /var/log/signup-report-monitor && sudo chown rolle:rolle /var/log/signup-report-monitor

# validate config + Matrix connectivity without starting the server
.venv/bin/python -m signup_report_monitor --check
```

### nginx

Add an exact-match location to the `chat.mementomori.social` 443 server block:

```nginx
location = /hooks/mastodon {
    proxy_pass http://127.0.0.1:8099;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Host $host;
}
```

`sudo nginx -t && sudo systemctl reload nginx`.

### systemd

```bash
sudo cp signup-report-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now signup-report-monitor
```

### Mastodon webhook

In Mastodon admin (Settings -> Webhooks) point the webhook URL at
`https://chat.mementomori.social/hooks/mastodon`, subscribe to `account.created`
and `report.created`, and use the signing secret from `.env`. Hit "resend" on a
past event and confirm `event=... matrix_http=200` appears in the log.

## Features

### GeoIP (2A)

Uses offline City + ASN mmdb databases; no signup IP leaves the host. The free
DB-IP Lite databases need no account or key (CC-BY, updated monthly):

```bash
cd geoip
curl -sSLO https://download.db-ip.com/free/dbip-city-lite-$(date +%Y-%m).mmdb.gz
curl -sSLO https://download.db-ip.com/free/dbip-asn-lite-$(date +%Y-%m).mmdb.gz
gunzip -f dbip-*.mmdb.gz && mv dbip-city-lite-*.mmdb dbip-city.mmdb && mv dbip-asn-lite-*.mmdb dbip-asn.mmdb
```

Point `GEOIP_CITY_DB` / `GEOIP_ASN_DB` at them (GeoLite2 files from MaxMind work
too, same format). If the files or `maxminddb` are missing, the location line is
simply omitted.

### AI assessment (2B)

Set `CLAUDE_ENABLED=true`. Runs **asynchronously**: the message posts instantly
with an "analysing" line, then the verdict is edited in, so the slow model call
never blocks or times out the webhook. For each signup the daemon runs
`claude -p ... --output-format json --model opus` **as the service user** (that
user must be logged into Claude Code), optionally with read-only web tools
(`CLAUDE_WEB=true`) to dig into the applicant's website and brand. It renders a coloured
`risk / verdict` line plus a short plain-prose assessment (the message never
names the model). The prompt has a scoring guide: reports about the person
(email, username) weigh more than reports about a shared VPN address, a vague
reason from a VPN with recent spam reports scores 75 or more, and the verdict
follows the score (under 40 allow, 40 to 74 review, 75 or more deny). The signup application text is untrusted, so the model gets
only `WebSearch`/`WebFetch`, never Bash. Uses the Claude Code subscription, not
the paid API.

The reason for joining and every website the model reads are written by the
applicant, so they can contain prompt injection. The model runs with only
`WebSearch` and `WebFetch` available (`--tools`), `--permission-mode dontAsk`,
no MCP servers and an empty working directory, so it cannot read files such
as `.env` or run commands. The daemon's own website check refuses addresses
that are not on the public internet. The worst an injected application can do
is talk the model into a softer verdict, and the verdict is only advice: a
human still approves or rejects.

### Reputation checks

Before the model runs, the daemon checks the signup itself, so the verdict
never depends on scraping abuse sites that block bots:

- IP: Spamhaus ZEN, SpamCop, Barracuda, DroneBL, PSBL and blocklist.de DNS
  blocklists, the Tor Project exit list, proxycheck.io (VPN, proxy, hosting)
  and, with `ABUSEIPDB_API_KEY`, AbuseIPDB
- IP, username and email: StopForumSpam (the email goes as an MD5 hash)
- Email domain: free mail or disposable, MX records
- Email domain and every website named in the application: Spamhaus DBL,
  SURBL and URIBL, registration date (RDAP, whois fallback) and the front page

Spamhaus and URIBL refuse queries that come through big public resolvers, so
those are asked from their own name servers (needs `dnspython`). The results
go into the prompt as facts and show in the card as short lines (IP checks,
StopForumSpam, Email domain, Website). The prompt also carries the instance's
live rules from `/api/v1/instance/rules`, so the verdict follows rule changes
without a code change.

### Finnish thread reply

Set `FINNISH_THREAD=true` to have the model write the recommendation in
Finnish too. It is posted as a thread reply ("Sama suomeksi:") under the
signup card, for moderators who read only Finnish. Off by default.

### Emoji approve/reject (2C)

Set `REACTIONS_ENABLED=true` and provide `MASTODON_ADMIN_TOKEN` (a token with
`admin:write`). The daemon runs a Matrix `/sync` loop; reacting to a signup
message with the checkmark emoji approves the account, the cross rejects it, and
the bot confirms in the room. The event_id -> account_id map is kept in a small
sqlite file under `STATE_DIR`.

## Logging

PII-safe by default: only the event type and Matrix HTTP status are logged
(`event=account.created matrix_http=200`). `DEBUG=true` additionally logs message
bodies; set it only transiently. `LOG_FILE` rotates at 5 MB (3 backups) and must
live outside any web-served directory.

## Operational notes

- Secrets live only in `.env` (gitignored). Never commit them.
- The webhook handler always returns 200 to Mastodon once the signature checks
  out, even if Matrix delivery failed, to avoid retry storms; delivery failures
  are visible in the log.
