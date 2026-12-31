# S-UI + Pure `.mrs` Subscription & Traffic Audit Stack

A production-tested setup combining **S-UI (sing-box)**, a **self-hosted Clash/Mihomo subscription pipeline (Sub-Store + Subconverter + Nginx TLS)**, **pure binary `.mrs` rule-sets**, and a **zero-gap packet-level traffic attribution tool**.

> All sensitive values (IPs, domains, keys, tokens, credentials) have been sanitized into placeholders for safe open-source publishing and reuse.

---

## Architecture

```mermaid
flowchart LR
    Client["Clash / Mihomo Client"] -->|"HTTPS :8443 Subscription"| NginxSub["Nginx (sub-store-ssl)"]
    NginxSub -->|"sub_filter (port hopping & uTLS)"| SubConv["Subconverter (:25500)"]
    SubConv -->|"Fetch node collection"| SubStore["Sub-Store (:3001)"]
    SubConv -.->|"Load .ini + .tpl + .list"| Rules["rules/ (22 .mrs providers)"]

    Client -->|"VLESS + REALITY :443"| SUI["S-UI / sing-box"]
    SUI -->|"Invalid handshake fallback :9443"| Fallback["Nginx TLS 1.3 Camouflage Site"]
    SUI -->|"Direct outbound"| Direct["Direct"]
    SUI -->|"Optional residential IP"| Socks5["Upstream SOCKS5"]

    Audit["traffic_audit.py (on-demand)"] -.->|"Read-only s-ui.db + eth0 pcap"| SUI
```

---

## Key Features

1. **S-UI (sing-box) with Self-Hosted REALITY Fallback**
   - Listens on `:443` for VLESS + REALITY; invalid handshakes or active probes fall back to a local TLS 1.3 Nginx static site on `127.0.0.1:9443` instead of borrowing a third-party SNI.
   - Hardened `systemd` service unit (`LimitNOFILE=1048576`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectHome=read-only`).

2. **Pure `.mrs` Binary Rulesets + Battle-Tested Tier 0–8 Routing**
   - All 22 public `rule-providers` use Mihomo's binary `.mrs` format for minimal memory footprint, fast matching, and automatic 24-hour updates.
   - **No rule-shadowing traps**: `mrs-apple-cn`, `mrs-microsoft-cn`, `mrs-games-cn`, `mrs-cn`, and high-bandwidth CDN domains (Apple App Store / OS updates / iCloud, Steam downloads, WeChat HTTPDNS `dns.wechat.com`, etc.) are placed **before** `mrs-geolocation-noncn`. In real-world testing, this reduced VPS proxy bandwidth usage by **80%+**, while keeping Apple Intelligence, Apple News, TestFlight, and Steam Store/Community routed through proxy.
   - **4 Proxy Groups**:
     - `PROXY` — primary daily proxy
     - `AI-PLATFORMS` — Claude, ChatGPT/OpenAI, Gemini/AI Studio/NotebookLM, Grok, Cursor, Antigravity, Apple Intelligence, Perplexity
     - `CALLS` — WhatsApp, Telegram voice/IP ranges, Google FCM
     - `US-SERVICES` — US streaming, education platforms, X/Twitter
   - **DNS & Fake-IP Tuning**: Domestic DoH (`223.5.5.5` / `doh.pub`) paired with a curated `fake-ip-filter` covering banking, WeChat/QQ, Microsoft 365, domestic AI platforms, and NAS/DDNS domains.

3. **Self-Hosted Subscription Stack (Docker Compose)**
   - Runs `sub-store`, `subconverter`, and `nginx:alpine`, exposing only `:8443` over HTTPS under a randomized secret path.
   - Uses Nginx `sub_filter` to automatically inject Hysteria2 port hopping (`20000-40000`) and enforce `client-fingerprint: chrome`.

4. **Operations & Zero-Gap Traffic Attribution**
   - `scripts/traffic_audit.py`: Zero-dependency Python 3 tool combining S-UI's SQLite traffic history with continuous `tcpdump` packet inspection (TLS SNI / DNS / HTTP / UDP) to pinpoint which client IP, app, or domain consumes the most bandwidth.
   - `scripts/sub-watchdog.sh`: 3-minute health check that auto-restarts unhealthy subscription containers.
   - `scripts/cleanup.sh` & `scripts/crontab.example`: Automated daily disk hygiene and online SQLite backups (`.backup`).

---

## Repository Structure

```text
.
├── README.md
├── .gitignore
├── s-ui/
│   ├── sing-box-config.json          # Core sing-box global config
│   ├── inbounds.example.json         # VLESS + REALITY inbound template
│   ├── outbounds.example.json        # Direct + optional upstream SOCKS5 outbound template
│   └── tls-reality.example.json      # REALITY server & client TLS template
├── sub-manager/
│   ├── docker-compose.yml            # Sub-Store + Subconverter + Nginx TLS stack
│   ├── pref.toml                     # Subconverter preferences
│   ├── nginx/
│   │   ├── sub-store.conf            # HTTPS :8443 subscription endpoint & sub_filter rules
│   │   └── reality-fallback.conf     # 127.0.0.1:9443 TLS 1.3 REALITY camouflage site
│   └── rules/
│       ├── clash_base_v2.tpl         # Mihomo/Clash base template (DNS, Sniffer, 22 .mrs providers)
│       ├── custom_rules_v2.ini       # Tier 0–8 routing rule chain
│       ├── my_direct.list            # Tier 0 custom direct rules (WeChat, CN apps, M365, CN AI, NAS)
│       ├── my_ai.list                # Tier 2 overseas AI platforms
│       ├── my_calls.list             # Tier 3 WhatsApp / Telegram VoIP IP ranges
│       └── my_us.list                # Tier 4 US streaming & services
├── systemd/
│   ├── s-ui.service                  # Hardened S-UI systemd unit
│   └── traffic-audit.service         # Optional background traffic attribution watcher
└── scripts/
    ├── traffic_audit.py              # S-UI history + live SNI/DNS/IP traffic attribution CLI
    ├── sub-watchdog.sh               # 3-minute subscription stack health watchdog
    ├── cleanup.sh                    # Daily log, Docker, and apt cleanup script
    └── crontab.example               # Example crontab (acme.sh, cleanup, watchdog, SQLite backup)
```

---

## Quick Start & Placeholder Checklist

Before deploying, search and replace the following placeholders across the repository:

| Placeholder | Description | Files |
| :--- | :--- | :--- |
| `<YOUR_VPS_IP>` | Your VPS public IPv4 address | `sub-manager/rules/my_direct.list`, `scripts/cleanup.sh` |
| `sub.example.com` | Domain for HTTPS `:8443` subscriptions | `sub-manager/docker-compose.yml`, `sub-manager/nginx/sub-store.conf`, `sub-manager/rules/clash_base_v2.tpl`, `sub-manager/rules/my_direct.list` |
| `vpn.example.com` | Primary proxy node domain | `sub-manager/rules/clash_base_v2.tpl`, `sub-manager/rules/my_direct.list` |
| `camouflage.example.com` | Self-hosted REALITY fallback domain | `s-ui/tls-reality.example.json`, `sub-manager/nginx/reality-fallback.conf` |
| `<YOUR_SUB_STORE_SECRET_PATH>` | Random Sub-Store backend path (24+ chars) | `sub-manager/docker-compose.yml`, `sub-manager/nginx/sub-store.conf` |
| `<YOUR_SUB_PUBLIC_TOKEN>` | Random Nginx subscription URL prefix (16+ chars) | `sub-manager/nginx/sub-store.conf` |
| `<YOUR_REALITY_*>` | REALITY private/public key & short ID from S-UI | `s-ui/tls-reality.example.json` |
| `<YOUR_UPSTREAM_SOCKS5_*>` | Optional residential SOCKS5 credentials | `s-ui/outbounds.example.json` |

### Start the Subscription Stack
```bash
cd sub-manager
docker compose up -d
```

### Run the Traffic Attribution Tool (On-Demand)
```bash
chmod +x scripts/traffic_audit.py
ln -sf "$(pwd)/scripts/traffic_audit.py" /usr/local/bin/traffic-audit

traffic-audit                 # S-UI historical stats + active socket snapshot
traffic-audit live -d 30      # 30-second live capture (SNI / DNS / HTTP / UDP)
traffic-audit report --days 7 # Summarize multi-day logs from watch mode
```

---

## Security Notes

- Never commit `s-ui.db`, `sub-store-data/`, TLS private keys (`*.key`, `*.pem`), or subscription URLs containing real UUIDs/passwords (excluded by `.gitignore`).
- Change `api_access_token` in `sub-manager/pref.toml` to a strong random value and keep `subconverter` and `sub-store` bound to `127.0.0.1` only.
