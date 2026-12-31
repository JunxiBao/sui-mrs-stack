#!/usr/bin/env python3
"""
traffic-audit: Server Traffic & App/Device Attribution Tool
Designed for Ubuntu + S-UI (sing-box) / general Linux servers.

Modes:
  traffic-audit              Quick overview (S-UI history + current active connections)
  traffic-audit history      Detailed S-UI historical traffic by user, day, and peak hours
  traffic-audit live         Real-time packet capture (SNI/DNS/HTTP/IP) to see which device & software uses traffic
  traffic-audit watch        Continuous background logger (writes JSONL every N seconds)
  traffic-audit report       Aggregate and display saved watch logs
"""

import argparse
import collections
import datetime
import ipaddress
import json
import os
import re
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import time

SUI_DB = "/usr/local/s-ui/db/s-ui.db"
DEFAULT_LOG = "/var/log/traffic-audit.jsonl"
TZ_CST = datetime.timezone(datetime.timedelta(hours=8))

# Well-known domain suffix / keyword -> Software / Service name
APP_DOMAIN_RULES = [
    # Video & Streaming
    (r"(googlevideo\.com|youtube\.com|ytimg\.com|youtu\.be|youtubei\.googleapis\.com)", "YouTube"),
    (r"(netflix\.com|nflxvideo\.net|nflximg\.net|nflxext\.com|nflxso\.net)", "Netflix"),
    (r"(tiktok\.com|tiktokcdn\.com|tiktokcdn-us\.com|tiktokv\.com|musical\.ly|byteoversea\.com|ibytedtos\.com)", "TikTok"),
    (r"(twitch\.tv|ttvnw\.net|jtvnw\.net)", "Twitch"),
    (r"(bilibili\.com|hdslb\.com|biliapi\.net|bilivideo\.com)", "Bilibili"),
    (r"(spotify\.com|scdn\.co|spotifycdn\.com)", "Spotify"),
    (r"(disneyplus\.com|bamgrid\.com|dssott\.com)", "Disney+"),
    (r"(vimeo\.com|vimeocdn\.com)", "Vimeo"),
    # AI & Dev
    (r"(openai\.com|chatgpt\.com|oaiusercontent\.com|oaistatic\.com)", "OpenAI / ChatGPT"),
    (r"(anthropic\.com|claude\.ai|claude\.com)", "Claude / Anthropic"),
    (r"(gemini\.google\.com|generativelanguage\.googleapis\.com|ai\.google\.dev|aistudio\.google\.com|deepmind\.com|antigravity\.google)", "Google AI / Gemini"),
    (r"(github\.com|githubusercontent\.com|githubassets\.com|github\.io)", "GitHub"),
    (r"(cursor\.sh|cursor\.com|cursor-cdn\.com)", "Cursor"),
    (r"(npmjs\.org|pypi\.org|pythonhosted\.org|docker\.io|docker\.com|ghcr\.io|huggingface\.co)", "Dev / Package Registry"),
    # Messaging & Social
    (r"(telegram\.org|t\.me|tdesktop\.com|telegra\.ph)", "Telegram"),
    (r"(discord\.com|discordapp\.com|discordapp\.net|discord\.gg)", "Discord"),
    (r"(whatsapp\.net|whatsapp\.com)", "WhatsApp"),
    (r"(instagram\.com|cdninstagram\.com)", "Instagram"),
    (r"(facebook\.com|fbcdn\.net|fbsbx\.com|meta\.com)", "Meta / Facebook"),
    (r"(twimg\.com|twitter\.com|x\.com|t\.co)", "X / Twitter"),
    (r"(reddit\.com|redd\.it|redditmedia\.com|redditstatic\.com)", "Reddit"),
    (r"(weixin\.qq\.com|wechat\.com|qpic\.cn|qq\.com)", "WeChat / QQ"),
    # Apple / Google / Microsoft Ecosystems
    (r"(icloud\.com|icloud-content\.com|apple\.com|mzstatic\.com|aaplimg\.com|cdn-apple\.com|apple-dns\.net|me\.com)", "Apple / iCloud"),
    (r"(google\.com|googleapis\.com|gstatic\.com|googleusercontent\.com|gvt1\.com|gvt2\.com|ggpht\.com|1e100\.net)", "Google Services"),
    (r"(microsoft\.com|windowsupdate\.com|msedge\.net|live\.com|office\.com|office365\.com|sharepoint\.com|onedrive\.com|msn\.com|azure\.com|xboxlive\.com)", "Microsoft / Windows"),
    # Gaming & Downloads
    (r"(steampowered\.com|steamcommunity\.com|steamstatic\.com|steamcontent\.com|steamserver\.net)", "Steam"),
    (r"(epicgames\.com|unrealengine\.com)", "Epic Games"),
    (r"(playstation\.net|playstation\.com)", "PlayStation"),
    (r"(nintendo\.net|nintendo\.com)", "Nintendo"),
    # Cloud / CDN / Infra
    (r"(cloudflare\.com|cloudflare-dns\.com|cloudflareinsights\.com|workers\.dev|pages\.dev)", "Cloudflare"),
    (r"(amazonaws\.com|cloudfront\.net|aws\.amazon\.com|amazon\.com)", "AWS / Amazon"),
    (r"(akamaiedge\.net|akamai\.net|akamaitechnologies\.com|akamaized\.net)", "Akamai CDN"),
    (r"(fastly\.net|fastlylb\.net)", "Fastly CDN"),
    (r"(dropbox\.com|dropboxusercontent\.com)", "Dropbox"),
    (r"(notion\.so|notion-static\.com)", "Notion"),
    (r"(zoom\.us|zoomgov\.com)", "Zoom"),
    (r"(tailscale\.com|tailscale\.io|ts\.net)", "Tailscale"),
]
APP_DOMAIN_REGEX = [(re.compile(r"(?:^|\.)" + pat + r"$", re.IGNORECASE), label) for pat, label in APP_DOMAIN_RULES]

# Well-known CIDR -> Service fallback (when SNI/DNS/rDNS isn't available)
CIDR_APP_RULES = [
    ("17.0.0.0/8", "Apple / iCloud"),
    ("149.154.160.0/20", "Telegram"),
    ("91.108.4.0/22", "Telegram"),
    ("91.108.8.0/22", "Telegram"),
    ("91.108.12.0/22", "Telegram"),
    ("91.108.16.0/22", "Telegram"),
    ("91.108.56.0/22", "Telegram"),
    ("91.105.192.0/23", "Telegram"),
    ("142.250.0.0/15", "Google / YouTube"),
    ("172.217.0.0/16", "Google / YouTube"),
    ("74.125.0.0/16", "Google / YouTube"),
    ("216.58.192.0/19", "Google / YouTube"),
    ("172.253.0.0/16", "Google / YouTube"),
    ("104.16.0.0/12", "Cloudflare (CDN/Apps)"),
    ("172.64.0.0/13", "Cloudflare (CDN/Apps)"),
    ("162.158.0.0/15", "Cloudflare (CDN/Apps)"),
    ("188.114.96.0/20", "Cloudflare (CDN/Apps)"),
    ("140.82.112.0/20", "GitHub"),
    ("185.199.108.0/22", "GitHub"),
    ("157.240.0.0/16", "Meta (IG/FB/WhatsApp)"),
    ("31.13.24.0/21", "Meta (IG/FB/WhatsApp)"),
    ("31.13.64.0/18", "Meta (IG/FB/WhatsApp)"),
    ("104.244.40.0/21", "X / Twitter"),
    ("162.159.128.0/20", "Discord / Cloudflare"),
    ("20.0.0.0/8", "Microsoft / Azure"),
    ("13.64.0.0/11", "Microsoft / Azure"),
    ("52.0.0.0/8", "AWS / Microsoft Cloud"),
    ("54.0.0.0/8", "AWS Cloud"),
    ("3.0.0.0/8", "AWS Cloud"),
    ("18.0.0.0/8", "AWS Cloud"),
    ("151.101.0.0/16", "Fastly CDN (Reddit/GitHub/etc.)"),
]
CIDR_NETS = [(ipaddress.ip_network(c), label) for c, label in CIDR_APP_RULES]


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0:
            return f"{n:7.2f} {unit}"
        n /= 1024.0
    return f"{n:7.2f} PB"


def fmt_rate(n_bytes, seconds):
    if seconds <= 0:
        return "   0.00 B/s"
    return fmt_bytes(n_bytes / seconds) + "/s"


def fmt_ts(ts):
    return datetime.datetime.fromtimestamp(ts, TZ_CST).strftime("%Y-%m-%d %H:%M")


def classify_target(domain, ip_str):
    if domain:
        d = domain.strip(".").lower()
        for rx, label in APP_DOMAIN_REGEX:
            if rx.search(d):
                return label
        parts = d.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return d
    if ip_str:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                for net, label in CIDR_NETS:
                    if ip_obj in net:
                        return label
        except ValueError:
            pass
    return "Other / Unknown IP"


def get_local_ips_and_ports():
    local_ips = {"127.0.0.1", "::1"}
    try:
        out = subprocess.check_output(["hostname", "-I"], text=True, stderr=subprocess.DEVNULL)
        for tok in out.split():
            local_ips.add(tok.strip())
    except Exception:
        pass

    listen_ports = set()
    try:
        out = subprocess.check_output(["ss", "-tulnH"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            local_addr = parts[4]
            if ":" in local_addr:
                port_s = local_addr.rsplit(":", 1)[-1]
                if port_s.isdigit():
                    listen_ports.add(int(port_s))
    except Exception:
        listen_ports.update({22, 80, 443, 8443})
    return local_ips, listen_ports


def clean_ip(addr_port):
    addr_port = addr_port.strip()
    if addr_port.startswith("["):
        host, _, port = addr_port[1:].rpartition("]:")
    else:
        host, _, port = addr_port.rpartition(":")
    if host.startswith("::ffff:"):
        host = host[7:]
    if "%" in host:
        host = host.split("%", 1)[0]
    try:
        p = int(port)
    except ValueError:
        p = 0
    return host, p


def rdns_lookup(ip_str, cache, timeout_budget=None):
    if ip_str in cache:
        return cache[ip_str]
    if timeout_budget is not None and time.monotonic() > timeout_budget:
        return ""
    old_to = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.4)
    try:
        host = socket.gethostbyaddr(ip_str)[0]
    except Exception:
        host = ""
    finally:
        socket.setdefaulttimeout(old_to)
    cache[ip_str] = host
    return host


# ============================================================================
# 1. S-UI Historical Traffic Analysis
# ============================================================================

def print_sui_history(days=7, compact=False):
    if not os.path.exists(SUI_DB):
        print(f"[!] 未找到 S-UI 数据库: {SUI_DB}")
        return

    conn = sqlite3.connect(f"file:{SUI_DB}?mode=ro", uri=True)
    cur = conn.cursor()

    print("=" * 78)
    print(" 1. S-UI 历史流量统计 (按账号 / 按天 / 峰值时段, 北京时间 UTC+8)")
    print("=" * 78)

    print("\n[账号累计总流量 (clients 表)]")
    print(f"  {'账号':<16} {'状态':<6} {'上传 (Up)':>12} {'下载 (Down)':>12} {'合计':>12}  {'最后在线'}")
    print("  " + "-" * 74)
    for name, enable, up, down, online_at in cur.execute(
        "SELECT name, enable, up, down, online_at FROM clients ORDER BY (up + down) DESC"
    ):
        st = "启用" if enable else "停用"
        last_on = fmt_ts(online_at) if online_at else "-"
        print(f"  {name:<16} {st:<6} {fmt_bytes(up):>12} {fmt_bytes(down):>12} {fmt_bytes(up + down):>12}  {last_on}")

    now = int(time.time())
    today_start = int(
        datetime.datetime.now(TZ_CST)
        .replace(hour=0, minute=0, second=0, microsecond=0)
        .timestamp()
    )
    windows = [
        ("今日 (0点起)", today_start),
        ("近 24 小时", now - 86400),
        (f"近 {days} 天", now - days * 86400),
        ("近 30 天", now - 30 * 86400),
    ]

    print("\n[分时段用户流量 (stats 明细表)]")
    print(f"  {'时段':<14} {'账号':<14} {'下载 (Down)':>12} {'上传 (Up)':>12} {'合计':>12}")
    print("  " + "-" * 68)
    for label, since in windows:
        rows = cur.execute(
            """
            SELECT tag,
                   SUM(CASE WHEN direction = 0 THEN traffic ELSE 0 END) AS dn,
                   SUM(CASE WHEN direction = 1 THEN traffic ELSE 0 END) AS up
            FROM stats
            WHERE resource = 'user' AND date_time >= ?
            GROUP BY tag
            ORDER BY (dn + up) DESC
            """,
            (since,),
        ).fetchall()
        if not rows:
            print(f"  {label:<14} {'(无记录)':<14}")
        for idx, (tag, dn, up) in enumerate(rows):
            lbl = label if idx == 0 else ""
            print(f"  {lbl:<14} {tag:<14} {fmt_bytes(dn):>12} {fmt_bytes(up):>12} {fmt_bytes(dn + up):>12}")

    since_days = now - days * 86400
    daily = collections.defaultdict(lambda: collections.defaultdict(int))
    hourly = collections.defaultdict(lambda: collections.defaultdict(int))
    for dt, tag, traffic in cur.execute(
        "SELECT date_time, tag, traffic FROM stats WHERE resource = 'user' AND date_time >= ?",
        (since_days,),
    ):
        d_obj = datetime.datetime.fromtimestamp(dt, TZ_CST)
        day_k = d_obj.strftime("%Y-%m-%d")
        hr_k = d_obj.strftime("%Y-%m-%d %H:00")
        daily[day_k][tag] += traffic
        hourly[hr_k][tag] += traffic

    print(f"\n[近 {days} 天每日流量趋势]")
    print(f"  {'日期':<12} {'总流量':>12}  {'各账号明细'}")
    print("  " + "-" * 74)
    for day_k in sorted(daily.keys(), reverse=True):
        tot = sum(daily[day_k].values())
        detail = ", ".join(
            f"{t}: {fmt_bytes(v).strip()}"
            for t, v in sorted(daily[day_k].items(), key=lambda x: -x[1])
        )
        print(f"  {day_k:<12} {fmt_bytes(tot):>12}  {detail}")

    top_n = 5 if compact else 12
    print(f"\n[近 {days} 天流量最高的 Top {top_n} 小时 (定位突发偷跑时段)]")
    print(f"  {'时段 (UTC+8)':<18} {'总流量':>12}  {'各账号明细'}")
    print("  " + "-" * 74)
    ranked_hours = sorted(hourly.items(), key=lambda kv: -sum(kv[1].values()))[:top_n]
    for hr_k, user_map in ranked_hours:
        tot = sum(user_map.values())
        detail = ", ".join(
            f"{t}: {fmt_bytes(v).strip()}"
            for t, v in sorted(user_map.items(), key=lambda x: -x[1])
        )
        print(f"  {hr_k:<18} {fmt_bytes(tot):>12}  {detail}")

    conn.close()


# ============================================================================
# 2. Instant Socket Snapshot (ss -tnip)
# ============================================================================

def read_ss_sockets():
    try:
        out = subprocess.check_output(["ss", "-tnipH"], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return []

    sockets = []
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.startswith((" ", "\t")):
            parts = line.split()
            info_line = lines[i + 1] if (i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t"))) else ""
            if len(parts) >= 5:
                lip, lport = clean_ip(parts[3])
                pip, pport = clean_ip(parts[4])
                proc = "unknown"
                m_proc = re.search(r'\(\("([^"]+)"', line)
                if m_proc:
                    proc = m_proc.group(1)
                m_sent = re.search(r"bytes_sent:(\d+)", info_line)
                m_recv = re.search(r"bytes_received:(\d+)", info_line)
                sent = int(m_sent.group(1)) if m_sent else 0
                recv = int(m_recv.group(1)) if m_recv else 0
                sockets.append(
                    {
                        "lip": lip,
                        "lport": lport,
                        "pip": pip,
                        "pport": pport,
                        "proc": proc,
                        "sent": sent,
                        "recv": recv,
                    }
                )
            i += 2 if info_line else 1
        else:
            i += 1
    return sockets


def print_ss_snapshot(top_n=12):
    _, listen_ports = get_local_ips_and_ports()
    sockets = read_ss_sockets()
    if not sockets:
        print("\n[!] 当前未读取到活跃 TCP 连接。")
        return

    print("\n" + "=" * 78)
    print(" 2. 当前活跃连接瞬时快照 (ss -tnip, 统计当前未断开的 TCP 连接累计流量)")
    print("=" * 78)

    by_proc = collections.defaultdict(lambda: [0, 0, 0])
    by_client = collections.defaultdict(lambda: [0, 0, 0, set()])
    by_dest = collections.defaultdict(lambda: [0, 0, 0])

    for s in sockets:
        if s["pip"] in ("127.0.0.1", "::1", ""):
            continue
        by_proc[s["proc"]][0] += s["sent"]
        by_proc[s["proc"]][1] += s["recv"]
        by_proc[s["proc"]][2] += 1

        if s["lport"] in listen_ports:
            by_client[s["pip"]][0] += s["sent"]
            by_client[s["pip"]][1] += s["recv"]
            by_client[s["pip"]][2] += 1
            by_client[s["pip"]][3].add(s["lport"])
        else:
            by_dest[s["pip"]][0] += s["sent"]
            by_dest[s["pip"]][1] += s["recv"]
            by_dest[s["pip"]][2] += 1

    print("\n[本机进程活跃连接流量]")
    print(f"  {'进程名':<16} {'连接数':>6} {'发送(出站)':>12} {'接收(入站)':>12} {'合计':>12}")
    print("  " + "-" * 64)
    for proc, (sent, recv, cnt) in sorted(by_proc.items(), key=lambda x: -(x[1][0] + x[1][1])):
        print(f"  {proc:<16} {cnt:>6} {fmt_bytes(sent):>12} {fmt_bytes(recv):>12} {fmt_bytes(sent + recv):>12}")

    print("\n[当前连入的客户端设备 / 出口IP (连入服务器监听端口)]")
    print(f"  {'客户端 IP':<20} {'连接数':>6} {'服务端口':<12} {'给客户端发(下载)':>16} {'客户端发来(上传)':>16}")
    print("  " + "-" * 76)
    for ip, (sent, recv, cnt, ports) in sorted(by_client.items(), key=lambda x: -(x[1][0] + x[1][1]))[:top_n]:
        p_str = ",".join(str(p) for p in sorted(ports))
        print(f"  {ip:<20} {cnt:>6} {p_str:<12} {fmt_bytes(sent):>16} {fmt_bytes(recv):>16}")

    rdns_cache = {}
    budget = time.monotonic() + 3.0
    top_dests = sorted(by_dest.items(), key=lambda x: -(x[1][0] + x[1][1]))[:top_n]
    dest_rows = []
    for ip, (sent, recv, cnt) in top_dests:
        host = rdns_lookup(ip, rdns_cache, budget)
        app = classify_target(host, ip)
        dest_rows.append((ip, host, app, sent, recv, cnt))

    print(f"\n[当前活跃出站目标 Top {top_n} (代理访问的软件/网站)]")
    print(f"  {'归类软件/服务':<20} {'目标 IP':<17} {'连接':>4} {'总流量':>11}  {'rDNS 域名'}")
    print("  " + "-" * 76)
    for ip, host, app, sent, recv, cnt in dest_rows:
        h_disp = (host[:30] + "..") if len(host) > 32 else (host or "-")
        print(f"  {app:<20} {ip:<17} {cnt:>4} {fmt_bytes(sent + recv):>11}  {h_disp}")

    print("\n[提示] 瞬时快照无法看到已关闭短连接和 TLS SNI 精确域名。")
    print("       要精准抓出正在跑流量的【具体软件/域名/UDP(QUIC)】，请运行:")
    print("       traffic-audit live -d 30    (实时抓包分析 30 秒)")


# ============================================================================
# 3. Deep Packet Capture (tcpdump pcap -> SNI / DNS / HTTP / IP / App)
# ============================================================================

def parse_dns_name(buf, offset, depth=0):
    if depth > 10:
        return "", offset
    labels = []
    orig_offset = offset
    jumped = False
    n = len(buf)
    while offset < n:
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= n:
                break
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = ptr
            depth += 1
            if depth > 10:
                break
            continue
        offset += 1
        if offset + length > n:
            break
        try:
            labels.append(buf[offset : offset + length].decode("ascii", errors="ignore"))
        except Exception:
            pass
        offset += length
    return ".".join(labels), (orig_offset if jumped else offset)


def parse_dns_response(payload, ip_to_domain):
    if len(payload) < 12:
        return
    flags = struct.unpack("!H", payload[2:4])[0]
    if not (flags & 0x8000):
        return
    qdcount, ancount = struct.unpack("!HH", payload[4:8])
    if ancount == 0:
        return
    off = 12
    qname = ""
    for _ in range(qdcount):
        name, off = parse_dns_name(payload, off)
        if not qname:
            qname = name
        off += 4
        if off > len(payload):
            return
    for _ in range(ancount):
        if off >= len(payload):
            break
        name, off = parse_dns_name(payload, off)
        if off + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", payload[off : off + 10])
        off += 10
        if off + rdlen > len(payload):
            break
        rdata = payload[off : off + rdlen]
        off += rdlen
        domain = qname or name
        if rtype == 1 and rdlen == 4 and domain:
            ip_s = socket.inet_ntop(socket.AF_INET, rdata)
            ip_to_domain[ip_s] = domain.lower()
        elif rtype == 28 and rdlen == 16 and domain:
            ip_s = socket.inet_ntop(socket.AF_INET6, rdata)
            ip_to_domain[ip_s] = domain.lower()


def parse_tls_sni(payload):
    n = len(payload)
    if n < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return ""
    if payload[5] != 0x01:
        return ""
    off = 5 + 4 + 2 + 32
    if off >= n:
        return ""
    sid_len = payload[off]
    off += 1 + sid_len
    if off + 2 > n:
        return ""
    cs_len = struct.unpack("!H", payload[off : off + 2])[0]
    off += 2 + cs_len
    if off + 1 > n:
        return ""
    comp_len = payload[off]
    off += 1 + comp_len
    if off + 2 > n:
        return ""
    ext_total = struct.unpack("!H", payload[off : off + 2])[0]
    off += 2
    end = min(n, off + ext_total)
    while off + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", payload[off : off + 4])
        off += 4
        if ext_type == 0x0000:
            if off + 5 <= end:
                if payload[off + 2] == 0:
                    name_len = struct.unpack("!H", payload[off + 3 : off + 5])[0]
                    if off + 5 + name_len <= n:
                        return payload[off + 5 : off + 5 + name_len].decode("ascii", errors="ignore").lower()
            return ""
        off += ext_len
    return ""


def parse_http_host(payload):
    if not payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ")):
        return ""
    try:
        head = payload[:400].decode("latin1", errors="ignore")
        m = re.search(r"\r\nHost:\s*([^\r\n:]+)", head, re.IGNORECASE)
        if m:
            return m.group(1).strip().lower()
    except Exception:
        pass
    return ""


def capture_window(iface, duration, verbose=True, shared_ip_domain=None):
    local_ips, listen_ports = get_local_ips_and_ports()
    ss_before = read_ss_sockets()

    cmd = ["tcpdump", "-i", iface, "-U", "-n", "-s", "512", "-w", "-"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    stop_flag = False

    def _sig_handler(signum, frame):
        nonlocal stop_flag
        stop_flag = True

    old_sigint = signal.signal(signal.SIGINT, _sig_handler)
    old_sigterm = signal.signal(signal.SIGTERM, _sig_handler)

    ip_to_domain = shared_ip_domain if shared_ip_domain is not None else {}
    if len(ip_to_domain) > 5000:
        for k in list(ip_to_domain.keys())[:2500]:
            del ip_to_domain[k]
    flow_to_domain = {}
    client_bytes = collections.defaultdict(lambda: [0, 0, set()])
    out_target_bytes = collections.defaultdict(lambda: [0, 0])

    start_t = time.monotonic()
    last_print = start_t
    pkt_count = 0
    total_wire = 0

    try:
        ghdr = proc.stdout.read(24)
        if len(ghdr) < 24:
            raise RuntimeError("tcpdump 启动失败或未收到数据包，请确认网卡名和 root 权限。")
        magic = struct.unpack("<I", ghdr[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", ghdr)

        fd = proc.stdout.fileno()
        buf = bytearray()

        while not stop_flag:
            now_t = time.monotonic()
            elapsed = now_t - start_t
            if duration > 0 and elapsed >= duration:
                break
            if verbose and (now_t - last_print) >= 5.0:
                rem = f" / {duration}s" if duration > 0 else ""
                print(
                    f"  ... 已抓包 {elapsed:.0f}s{rem} | 包数: {pkt_count} | "
                    f"总流量: {fmt_bytes(total_wire).strip()} | 已识别域名数: {len(ip_to_domain)}",
                    flush=True,
                )
                last_print = now_t

            rlist, _, _ = select.select([fd], [], [], 0.25)
            if not rlist:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)

            pos = 0
            blen = len(buf)
            while blen - pos >= 16:
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(endian + "IIII", buf, pos)
                if blen - pos < 16 + incl_len:
                    break
                pkt = buf[pos + 16 : pos + 16 + incl_len]
                pos += 16 + incl_len
                pkt_count += 1
                total_wire += orig_len

                if linktype == 1:
                    if incl_len < 14:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 12)[0]
                    l3_off = 14
                    if eth_type == 0x8100 and incl_len >= 18:
                        eth_type = struct.unpack_from("!H", pkt, 16)[0]
                        l3_off = 18
                elif linktype == 113:
                    if incl_len < 16:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 14)[0]
                    l3_off = 16
                elif linktype == 276:
                    if incl_len < 20:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 0)[0]
                    l3_off = 20
                else:
                    continue

                if eth_type == 0x0800:
                    if incl_len < l3_off + 20:
                        continue
                    v_ihl = pkt[l3_off]
                    ihl = (v_ihl & 0x0F) * 4
                    proto_num = pkt[l3_off + 9]
                    src_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 12 : l3_off + 16])
                    dst_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 16 : l3_off + 20])
                    l4_off = l3_off + ihl
                elif eth_type == 0x86DD:
                    if incl_len < l3_off + 40:
                        continue
                    proto_num = pkt[l3_off + 6]
                    src_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 8 : l3_off + 24])
                    dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 24 : l3_off + 40])
                    l4_off = l3_off + 40
                else:
                    continue

                if proto_num == 6:
                    if incl_len < l4_off + 20:
                        continue
                    sport, dport = struct.unpack_from("!HH", pkt, l4_off)
                    data_off = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
                    payload = bytes(pkt[l4_off + data_off :]) if incl_len > l4_off + data_off else b""
                    proto = "TCP"
                elif proto_num == 17:
                    if incl_len < l4_off + 8:
                        continue
                    sport, dport = struct.unpack_from("!HH", pkt, l4_off)
                    payload = bytes(pkt[l4_off + 8 :]) if incl_len > l4_off + 8 else b""
                    proto = "UDP"
                else:
                    continue

                if proto == "UDP" and sport == 53 and payload:
                    parse_dns_response(payload, ip_to_domain)

                src_local = src_ip in local_ips
                dst_local = dst_ip in local_ips
                if src_local == dst_local:
                    continue

                if src_local:
                    lip, lport, rip, rport, is_out = src_ip, sport, dst_ip, dport, True
                else:
                    lip, lport, rip, rport, is_out = dst_ip, dport, src_ip, sport, False

                if lport in listen_ports:
                    if is_out:
                        client_bytes[rip][0] += orig_len
                    else:
                        client_bytes[rip][1] += orig_len
                    client_bytes[rip][2].add(lport)
                else:
                    fkey = (proto, rip, rport, lport)
                    if is_out and payload and fkey not in flow_to_domain:
                        if proto == "TCP":
                            dom = parse_tls_sni(payload) or parse_http_host(payload)
                            if dom:
                                flow_to_domain[fkey] = dom
                                ip_to_domain[rip] = dom

                    key_target = (rip, rport, proto)
                    if is_out:
                        out_target_bytes[key_target][0] += orig_len
                    else:
                        out_target_bytes[key_target][1] += orig_len

            if pos > 0:
                del buf[:pos]
    finally:
        signal.signal(signal.SIGINT, old_sigint)
        signal.signal(signal.SIGTERM, old_sigterm)
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    elapsed = max(0.1, time.monotonic() - start_t)
    ss_after = read_ss_sockets()

    def _agg_ss(socks):
        m = {}
        for s in socks:
            k = (s["lip"], s["lport"], s["pip"], s["pport"], s["proc"])
            m[k] = (s["sent"], s["recv"])
        return m

    b_map = _agg_ss(ss_before)
    a_map = _agg_ss(ss_after)
    proc_delta = collections.defaultdict(lambda: [0, 0])
    for k, (sa, ra) in a_map.items():
        sb, rb = b_map.get(k, (0, 0))
        ds = max(0, sa - sb)
        dr = max(0, ra - rb)
        if ds or dr:
            proc_delta[k[4]][0] += ds
            proc_delta[k[4]][1] += dr

    rdns_cache = {}
    budget = time.monotonic() + 3.0
    top_targets = sorted(out_target_bytes.items(), key=lambda x: -(x[1][0] + x[1][1]))[:40]
    for (rip, rport, proto), _ in top_targets:
        if rip not in ip_to_domain:
            h = rdns_lookup(rip, rdns_cache, budget)
            if h:
                ip_to_domain[rip] = h

    app_stats = collections.defaultdict(lambda: [0, 0, set()])
    dest_merged = collections.defaultdict(lambda: [0, 0, set()])

    for (rip, rport, proto), (tx, rx) in out_target_bytes.items():
        dom = ip_to_domain.get(rip, "")
        app = classify_target(dom, rip)
        app_stats[app][0] += tx
        app_stats[app][1] += rx
        if dom:
            app_stats[app][2].add(dom)
        label = dom if dom else rip
        dest_merged[(label, proto)][0] += tx
        dest_merged[(label, proto)][1] += rx
        dest_merged[(label, proto)][2].add(rport)

    return {
        "ts": int(time.time()),
        "elapsed": elapsed,
        "pkt_count": pkt_count,
        "total_wire": total_wire,
        "clients": {
            ip: {"down": v[0], "up": v[1], "ports": sorted(v[2])}
            for ip, v in client_bytes.items()
        },
        "apps": {
            app: {"tx": v[0], "rx": v[1], "domains": sorted(v[2])[:4]}
            for app, v in app_stats.items()
        },
        "dests": [
            {"target": k[0], "proto": k[1], "tx": v[0], "rx": v[1], "ports": sorted(v[2])[:3]}
            for k, v in dest_merged.items()
        ],
        "proc_delta": {p: {"tx": v[0], "rx": v[1]} for p, v in proc_delta.items()},
    }


def print_capture_result(res, top_n=15):
    elapsed = res["elapsed"]
    print("\n" + "=" * 78)
    print(f" 实时流量归因报告 | 采样时长: {elapsed:.1f}s | 抓包数: {res['pkt_count']} | 总线流量: {fmt_bytes(res['total_wire']).strip()}")
    print("=" * 78)

    clients = res["clients"]
    tot_cli = sum(v["down"] + v["up"] for v in clients.values()) or 1
    print(f"\n[1] 哪台设备/出口 IP 在耗流量 (客户端 -> 服务器监听端口)")
    print(f"  {'客户端 IP':<20} {'占比':>6} {'总流量':>11} {'速率':>12} {'下载(下发)':>11} {'上传(发来)':>11}  {'端口'}")
    print("  " + "-" * 80)
    for ip, v in sorted(clients.items(), key=lambda x: -(x[1]["down"] + x[1]["up"]))[:top_n]:
        tot = v["down"] + v["up"]
        pct = tot * 100.0 / tot_cli
        ports = ",".join(str(p) for p in v["ports"])
        print(
            f"  {ip:<20} {pct:5.1f}% {fmt_bytes(tot):>11} {fmt_rate(tot, elapsed):>12} "
            f"{fmt_bytes(v['down']):>11} {fmt_bytes(v['up']):>11}  {ports}"
        )
    if not clients:
        print("  (采样期间无客户端入站流量)")

    apps = res["apps"]
    tot_app = sum(v["tx"] + v["rx"] for v in apps.values()) or 1
    print(f"\n[2] 哪个软件 / 服务耗流量最多 (按 SNI / DNS / IP 归类)")
    print(f"  {'软件/服务':<22} {'占比':>6} {'总流量':>11} {'速率':>12}  {'代表域名'}")
    print("  " + "-" * 80)
    for app, v in sorted(apps.items(), key=lambda x: -(x[1]["tx"] + x[1]["rx"]))[:top_n]:
        tot = v["tx"] + v["rx"]
        pct = tot * 100.0 / tot_app
        doms = ", ".join(v["domains"][:2])
        if len(doms) > 34:
            doms = doms[:32] + ".."
        print(f"  {app:<22} {pct:5.1f}% {fmt_bytes(tot):>11} {fmt_rate(tot, elapsed):>12}  {doms or '-'}")
    if not apps:
        print("  (采样期间无出站目标流量)")

    dests = res["dests"]
    print(f"\n[3] 具体域名 / 目标地址 Top {top_n} (含 TCP 与 UDP/QUIC)")
    print(f"  {'目标域名 / IP':<38} {'协议':<5} {'端口':<7} {'总流量':>11} {'速率':>12}")
    print("  " + "-" * 78)
    for d in sorted(dests, key=lambda x: -(x["tx"] + x["rx"]))[:top_n]:
        tot = d["tx"] + d["rx"]
        t_disp = (d["target"][:36] + "..") if len(d["target"]) > 38 else d["target"]
        p_str = ",".join(str(p) for p in d["ports"])
        print(f"  {t_disp:<38} {d['proto']:<5} {p_str:<7} {fmt_bytes(tot):>11} {fmt_rate(tot, elapsed):>12}")

    pdelta = res["proc_delta"]
    if pdelta:
        print(f"\n[4] 本机进程活跃 TCP 增量")
        print(f"  {'进程名':<18} {'发送':>12} {'接收':>12} {'合计':>12}")
        print("  " + "-" * 58)
        for p, v in sorted(pdelta.items(), key=lambda x: -(x[1]["tx"] + x[1]["rx"]))[:8]:
            print(f"  {p:<18} {fmt_bytes(v['tx']):>12} {fmt_bytes(v['rx']):>12} {fmt_bytes(v['tx'] + v['rx']):>12}")


# ============================================================================
# 4. Watch & Report (Long-term Logging)
# ============================================================================

def cmd_watch(args):
    """Zero-gap continuous single-process tcpdump watcher. Flushes stats every `interval` seconds without restarting tcpdump."""
    print(f"[*] 启动零空窗持续流量审计: 网卡={args.iface}, 落盘周期={args.interval}s, 日志={args.log}", flush=True)
    local_ips, listen_ports = get_local_ips_and_ports()
    cmd = ["tcpdump", "-i", args.iface, "-U", "-n", "-s", "512", "-w", "-"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    stop_flag = False
    def _sig_handler(signum, frame):
        nonlocal stop_flag
        stop_flag = True

    old_sigint = signal.signal(signal.SIGINT, _sig_handler)
    old_sigterm = signal.signal(signal.SIGTERM, _sig_handler)

    ip_to_domain = {}
    flow_to_domain = {}
    client_bytes = collections.defaultdict(lambda: [0, 0, set()])
    out_target_bytes = collections.defaultdict(lambda: [0, 0])
    pkt_count = 0
    total_wire = 0
    window_start = time.monotonic()

    def flush_window(now_mono):
        nonlocal client_bytes, out_target_bytes, pkt_count, total_wire, window_start
        elapsed = max(0.1, now_mono - window_start)
        app_stats = collections.defaultdict(lambda: [0, 0, set()])
        dest_merged = collections.defaultdict(lambda: [0, 0, set()])

        for (rip, rport, proto), (tx, rx) in out_target_bytes.items():
            dom = ip_to_domain.get(rip, "")
            app = classify_target(dom, rip)
            app_stats[app][0] += tx
            app_stats[app][1] += rx
            if dom:
                app_stats[app][2].add(dom)
            label = dom if dom else rip
            dest_merged[(label, proto)][0] += tx
            dest_merged[(label, proto)][1] += rx
            dest_merged[(label, proto)][2].add(rport)

        dests_list = [
            {"target": k[0], "proto": k[1], "tx": v[0], "rx": v[1], "ports": sorted(v[2])[:3]}
            for k, v in dest_merged.items()
        ]
        dests_list.sort(key=lambda x: -(x["tx"] + x["rx"]))

        rec = {
            "ts": int(time.time()),
            "elapsed": round(elapsed, 2),
            "pkt_count": pkt_count,
            "total_wire": total_wire,
            "clients": {
                ip: {"down": v[0], "up": v[1], "ports": sorted(v[2])}
                for ip, v in client_bytes.items()
            },
            "apps": {
                app: {"tx": v[0], "rx": v[1], "domains": sorted(v[2])[:4]}
                for app, v in app_stats.items()
            },
            "dests": dests_list[:30],
        }
        with open(args.log, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

        top_app = max(rec["apps"].items(), key=lambda x: x[1]["tx"] + x[1]["rx"])[0] if rec["apps"] else "-"
        top_cli = max(rec["clients"].items(), key=lambda x: x[1]["down"] + x[1]["up"])[0] if rec["clients"] else "-"
        print(
            f"[{fmt_ts(rec['ts'])}] 流量={fmt_bytes(total_wire).strip()} | 包数={pkt_count} | "
            f"最大客户端={top_cli} | 最大软件={top_app} | 域名缓存={len(ip_to_domain)}",
            flush=True,
        )

        # Reset window counters; keep ip_to_domain / flow_to_domain bounded
        client_bytes = collections.defaultdict(lambda: [0, 0, set()])
        out_target_bytes = collections.defaultdict(lambda: [0, 0])
        pkt_count = 0
        total_wire = 0
        window_start = now_mono
        if len(ip_to_domain) > 6000:
            for k in list(ip_to_domain.keys())[:3000]:
                del ip_to_domain[k]
        if len(flow_to_domain) > 12000:
            for k in list(flow_to_domain.keys())[:6000]:
                del flow_to_domain[k]

    try:
        ghdr = proc.stdout.read(24)
        if len(ghdr) < 24:
            raise RuntimeError("tcpdump 启动失败，请确认网卡名和 root 权限。")
        magic = struct.unpack("<I", ghdr[:4])[0]
        endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        _, _, _, _, _, _, linktype = struct.unpack(endian + "IHHiIII", ghdr)

        fd = proc.stdout.fileno()
        buf = bytearray()

        while not stop_flag:
            now_mono = time.monotonic()
            if now_mono - window_start >= args.interval:
                flush_window(now_mono)

            rlist, _, _ = select.select([fd], [], [], 0.5)
            if not rlist:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf.extend(chunk)

            pos = 0
            blen = len(buf)
            while blen - pos >= 16:
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack_from(endian + "IIII", buf, pos)
                if blen - pos < 16 + incl_len:
                    break
                pkt = buf[pos + 16 : pos + 16 + incl_len]
                pos += 16 + incl_len
                pkt_count += 1
                total_wire += orig_len

                if linktype == 1:
                    if incl_len < 14:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 12)[0]
                    l3_off = 14
                    if eth_type == 0x8100 and incl_len >= 18:
                        eth_type = struct.unpack_from("!H", pkt, 16)[0]
                        l3_off = 18
                elif linktype == 113:
                    if incl_len < 16:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 14)[0]
                    l3_off = 16
                elif linktype == 276:
                    if incl_len < 20:
                        continue
                    eth_type = struct.unpack_from("!H", pkt, 0)[0]
                    l3_off = 20
                else:
                    continue

                if eth_type == 0x0800:
                    if incl_len < l3_off + 20:
                        continue
                    ihl = (pkt[l3_off] & 0x0F) * 4
                    proto_num = pkt[l3_off + 9]
                    src_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 12 : l3_off + 16])
                    dst_ip = socket.inet_ntop(socket.AF_INET, pkt[l3_off + 16 : l3_off + 20])
                    l4_off = l3_off + ihl
                elif eth_type == 0x86DD:
                    if incl_len < l3_off + 40:
                        continue
                    proto_num = pkt[l3_off + 6]
                    src_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 8 : l3_off + 24])
                    dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[l3_off + 24 : l3_off + 40])
                    l4_off = l3_off + 40
                else:
                    continue

                if proto_num == 6:
                    if incl_len < l4_off + 20:
                        continue
                    sport, dport = struct.unpack_from("!HH", pkt, l4_off)
                    data_off = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
                    payload = bytes(pkt[l4_off + data_off :]) if incl_len > l4_off + data_off else b""
                    proto = "TCP"
                elif proto_num == 17:
                    if incl_len < l4_off + 8:
                        continue
                    sport, dport = struct.unpack_from("!HH", pkt, l4_off)
                    payload = bytes(pkt[l4_off + 8 :]) if incl_len > l4_off + 8 else b""
                    proto = "UDP"
                else:
                    continue

                if proto == "UDP" and sport == 53 and payload:
                    parse_dns_response(payload, ip_to_domain)

                src_local = src_ip in local_ips
                dst_local = dst_ip in local_ips
                if src_local == dst_local:
                    continue

                if src_local:
                    lip, lport, rip, rport, is_out = src_ip, sport, dst_ip, dport, True
                else:
                    lip, lport, rip, rport, is_out = dst_ip, dport, src_ip, sport, False

                if lport in listen_ports:
                    if is_out:
                        client_bytes[rip][0] += orig_len
                    else:
                        client_bytes[rip][1] += orig_len
                    client_bytes[rip][2].add(lport)
                else:
                    fkey = (proto, rip, rport, lport)
                    if is_out and payload and fkey not in flow_to_domain:
                        if proto == "TCP":
                            dom = parse_tls_sni(payload) or parse_http_host(payload)
                            if dom:
                                flow_to_domain[fkey] = dom
                                ip_to_domain[rip] = dom
                    key_target = (rip, rport, proto)
                    if is_out:
                        out_target_bytes[key_target][0] += orig_len
                    else:
                        out_target_bytes[key_target][1] += orig_len

            if pos > 0:
                del buf[:pos]
        if pkt_count > 0:
            flush_window(time.monotonic())
    finally:
        signal.signal(signal.SIGINT, old_sigint)
        signal.signal(signal.SIGTERM, old_sigterm)
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def cmd_report(args):
    if not os.path.exists(args.log):
        print(f"[!] 日志文件不存在: {args.log}")
        print("    请先运行 `traffic-audit watch` 或 `traffic-audit live --save ...` 采集数据。")
        return

    hours = args.days * 24 if getattr(args, 'days', 0) > 0 else args.hours
    since = int(time.time()) - hours * 3600
    clients = collections.defaultdict(lambda: [0, 0])
    apps = collections.defaultdict(lambda: [0, 0, set()])
    dests = collections.defaultdict(lambda: [0, 0])
    total_elapsed = 0.0
    windows = 0

    with open(args.log, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("ts", 0) < since:
                continue
            windows += 1
            total_elapsed += rec.get("elapsed", 0.0)
            for ip, v in rec.get("clients", {}).items():
                clients[ip][0] += v.get("down", 0)
                clients[ip][1] += v.get("up", 0)
            for app, v in rec.get("apps", {}).items():
                apps[app][0] += v.get("tx", 0)
                apps[app][1] += v.get("rx", 0)
                for d in v.get("domains", []):
                    apps[app][2].add(d)
            for d in rec.get("dests", []):
                k = (d["target"], d["proto"])
                dests[k][0] += d.get("tx", 0)
                dests[k][1] += d.get("rx", 0)

    if windows == 0:
        print(f"[!] 最近 {hours} 小时内没有采集记录。")
        return

    merged = {
        "elapsed": total_elapsed,
        "pkt_count": windows,
        "total_wire": sum(v[0] + v[1] for v in clients.values()) + sum(v[0] + v[1] for v in apps.values()),
        "clients": {ip: {"down": v[0], "up": v[1], "ports": []} for ip, v in clients.items()},
        "apps": {app: {"tx": v[0], "rx": v[1], "domains": sorted(v[2])[:4]} for app, v in apps.items()},
        "dests": [{"target": k[0], "proto": k[1], "tx": v[0], "rx": v[1], "ports": []} for k, v in dests.items()],
        "proc_delta": {},
    }
    print(f"\n[*] 汇总日志文件: {args.log} (最近 {hours} 小时, 共 {windows} 个采样窗口)")
    print_capture_result(merged, top_n=args.top)


def detect_default_iface():
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
        m = re.search(r"\bdev\s+(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "eth0"


def main():
    default_if = detect_default_iface()
    parser = argparse.ArgumentParser(
        prog="traffic-audit",
        description="服务器流量归因脚本: 查看哪台设备(账号/IP)和哪个软件(域名/服务)消耗最多流量",
    )
    sub = parser.add_subparsers(dest="cmd")

    p_ov = sub.add_parser("overview", help="默认模式: S-UI 历史统计 + 当前活跃连接快照")
    p_ov.add_argument("--days", type=int, default=7, help="历史统计天数 (默认 7)")
    p_ov.add_argument("--top", type=int, default=12, help="显示 Top N 条目 (默认 12)")

    p_hist = sub.add_parser("history", help="查看 S-UI 历史流量详情 (账号/每日/峰值小时)")
    p_hist.add_argument("--days", type=int, default=14, help="查看最近 N 天 (默认 14)")

    p_live = sub.add_parser("live", help="实时抓包分析 (精准识别客户端IP、SNI域名、UDP/QUIC、软件归类)")
    p_live.add_argument("-d", "--duration", type=int, default=30, help="抓包时长(秒), 0=一直抓直到Ctrl+C (默认 30)")
    p_live.add_argument("-i", "--iface", default=default_if, help=f"监听网卡 (默认 {default_if})")
    p_live.add_argument("--top", type=int, default=15, help="显示 Top N 条目 (默认 15)")
    p_live.add_argument("--save", default="", help="可选: 追加保存结果到 JSONL 文件")

    p_watch = sub.add_parser("watch", help="持续后台记录模式 (每周期写入 JSONL 日志)")
    p_watch.add_argument("-i", "--iface", default=default_if, help=f"监听网卡 (默认 {default_if})")
    p_watch.add_argument("--interval", type=int, default=60, help="每个采样周期秒数 (默认 60)")
    p_watch.add_argument("--log", default=DEFAULT_LOG, help=f"日志路径 (默认 {DEFAULT_LOG})")

    p_rep = sub.add_parser("report", help="汇总查看 watch 模式记录的日志")
    p_rep.add_argument("--log", default=DEFAULT_LOG, help=f"日志路径 (默认 {DEFAULT_LOG})")
    p_rep.add_argument("--hours", type=int, default=24, help="汇总最近 N 小时 (默认 24)")
    p_rep.add_argument("--days", type=int, default=0, help="汇总最近 N 天 (设置后覆盖 --hours, 例如 --days 7)")
    p_rep.add_argument("--top", type=int, default=15, help="显示 Top N 条目 (默认 15)")

    args = parser.parse_args()
    if args.cmd in (None, "overview"):
        days = getattr(args, "days", 7)
        top = getattr(args, "top", 12)
        print_sui_history(days=days, compact=True)
        print_ss_snapshot(top_n=top)
    elif args.cmd == "history":
        print_sui_history(days=args.days, compact=False)
    elif args.cmd == "live":
        dur_txt = f"{args.duration} 秒" if args.duration > 0 else "持续抓包 (按 Ctrl+C 结束并出报告)"
        print(f"[*] 开始实时流量抓包分析: 网卡={args.iface}, 时长={dur_txt} ...")
        res = capture_window(args.iface, args.duration, verbose=True)
        print_capture_result(res, top_n=args.top)
        if args.save:
            res_save = dict(res)
            res_save["dests"] = sorted(res["dests"], key=lambda x: -(x["tx"] + x["rx"]))[:30]
            with open(args.save, "a", encoding="utf-8") as f:
                f.write(json.dumps(res_save, ensure_ascii=False) + "\n")
            print(f"\n[*] 已保存本次采样记录到: {args.save}")
    elif args.cmd == "watch":
        cmd_watch(args)
    elif args.cmd == "report":
        cmd_report(args)


if __name__ == "__main__":
    main()
