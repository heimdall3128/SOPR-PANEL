#!/usr/bin/env python3
"""
Over-Panel: who was connected, from which address, with which device and for how long.

Every ten seconds Xray is asked for the clients that are online and their addresses (one small request to its own API, no
access log). What it answers becomes rows "from - until" in /etc/over-panel/sessions.db, next to the times a device was limited. The name of a device comes from the
app that fetched the subscription. The panel, the reseller portal and the subscription page all read the same report.

  overpanel-sessions.py report <client name>     what the panel shows, as JSON
"""
import importlib.util
import ipaddress
import json
import os
import re
import select
import socket
import sqlite3
import struct
import sys
import threading
import time
from datetime import datetime, timedelta

PANEL_DB = "/etc/over-panel/over-panel.db"
SESS_DB = "/etc/over-panel/sessions.db"
LIMIT_DB = "/etc/over-panel/overpanel_iplimit.db"
LIMIT_PY = "/usr/local/over-panel/overpanel-iplimit.py"
XRAY_CFG = "/usr/local/over-panel/bin/config.json"
BAN_ACTION = "/etc/fail2ban/action.d/3x-ipl.conf"     # names the file into which fail2ban writes who is limited and for how long
BAN_LOGS = ("/var/log/over-panel/3xipl-banned.log", "/var/log/x-ui/3xipl-banned.log")
FOREVER = 365 * 86400     # a pause longer than this ends only by hand
SUB_LOG = "/var/log/nginx/ov_sub.log"     # one line for every app that fetches its subscription (see overpanel-online-api.py)

TICK = 10          # seconds between two questions to Xray
SAVE = 30          # seconds between two writes
GAP = 300          # a break shorter than this is the same connection: phones close and open it all the time
LIVE = 75          # seen within this time: connected now
DAYS = 30          # how long the rows are kept
ROWS = 400         # and how many of one client

OWN = set()        # addresses of this server (an app that is connected fetches its subscription through it)


# ---------------------------------------------------------------- Xray
def _grpc(port, path, body=b"", timeout=4.0, window=32 << 20):
    """One gRPC question over plain HTTP/2, without a library."""
    def frame(kind, flags, sid, p=b""):
        return struct.pack(">I", len(p))[1:] + bytes((kind, flags)) + struct.pack(">I", sid) + p

    def head(k, v):
        return b"\x00" + bytes((len(k),)) + k + bytes((len(v),)) + v

    heads = b"".join(head(k, v) for k, v in (
        (b":method", b"POST"), (b":scheme", b"http"), (b":path", path.encode()), (b":authority", b"localhost"),
        (b"content-type", b"application/grpc"), (b"te", b"trailers")))
    s = socket.create_connection(("127.0.0.1", port), timeout)
    s.settimeout(timeout)
    try:
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, struct.pack(">HI", 4, window)) + frame(8, 0, 0, struct.pack(">I", window))
                  + frame(1, 4, 1, heads) + frame(0, 1, 1, b"\x00" + struct.pack(">I", len(body)) + body))
        buf, data, end = b"", b"", time.monotonic() + timeout * 2
        while True:
            while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
                x = s.recv(65536)
                if not x or time.monotonic() > end:
                    raise OSError("Xray closed the connection")
                buf += x
            n = int.from_bytes(buf[:3], "big")
            kind, flags, sid = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            p, buf = buf[9:9 + n], buf[9 + n:]
            if kind == 4 and not flags & 1:
                s.sendall(frame(4, 1, 0))
            elif kind == 6 and not flags & 1:
                s.sendall(frame(6, 1, 0, p))
            elif kind in (3, 7):
                raise OSError("Xray refused the question")
            elif kind == 0 and sid == 1:
                data += p
            if sid == 1 and flags & 1 and kind in (0, 1):
                break
    finally:
        s.close()
    if len(data) < 5:
        raise OSError("Xray gave no answer")
    return data[5:5 + struct.unpack(">I", data[1:5])[0]]


def _fields(b):
    """The fields of a protobuf message."""
    i, n = 0, len(b)

    def num():
        nonlocal i
        r = sh = 0
        while True:
            c = b[i]
            i += 1
            r |= (c & 127) << sh
            sh += 7
            if c < 128:
                return r
    while i < n:
        k = num()
        w = k & 7
        if w == 0:
            yield k >> 3, num()
        elif w == 2:
            m = num()
            yield k >> 3, b[i:i + m]
            i += m
        elif w in (1, 5):
            i += 8 if w == 1 else 4
        else:
            raise ValueError("protobuf")


def xray_online(port):
    """{client: [addresses]} of everybody with an open connection."""
    out = {}
    try:
        for f, user in _fields(_grpc(port, "/xray.app.stats.command.StatsService/GetUsersStats")):
            if f != 1:
                continue
            mail, ips = "", []
            for g, v in _fields(user):
                if g == 1:
                    mail = v.decode("utf-8", "replace")
                elif g == 2:
                    ips.append(clean_ip(dict(_fields(v)).get(1, b"").decode("ascii", "replace")))
            if mail:
                out[mail] = [x for x in ips if x]
    except IndexError:
        raise ValueError("protobuf")
    return out


_PORT = {"key": None, "port": 0, "in": frozenset()}


def api_port():
    st = os.stat(XRAY_CFG)
    if _PORT["key"] != st.st_mtime_ns:
        with open(XRAY_CFG, encoding="utf-8") as f:
            cfg = json.load(f)
        tag = (cfg.get("api") or {}).get("tag") or "api"
        ports = set()
        for i in cfg.get("inbounds") or []:
            if i.get("tag") != tag and i.get("listen") not in ("127.0.0.1", "::1", "localhost"):
                for part in str(i.get("port", "")).split(","):
                    a, _, b = part.strip().partition("-")
                    if a.isdigit() and (not b or b.isdigit()):
                        ports.update(range(int(a), min(int(b or a), 65535) + 1))
        SYSTEMS_SEEN.ports = _PORT["in"] = frozenset(ports)
        _PORT.update(key=st.st_mtime_ns, port=next((int(i["port"]) for i in cfg.get("inbounds") or [] if i.get("tag") == tag and str(i.get("port", "")).isdigit()), 0))
    return _PORT["port"]


def clean_ip(ip):
    ip = str(ip or "").strip().strip("[]")
    return ip[7:] if ip.lower().startswith("::ffff:") and "." in ip else ip


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return True


# ---------------------------------------------------------------- the system behind a connection
# The first packet of every TCP connection lists its options in an order that only the system of the device decides, no app and no
# setting: Windows, Apple and Android/Linux each have their own. So the kind of a device is read from the VPN connection itself,
# also when a phone and a computer share one address at home.
def system_of(ttl, window, options):
    kinds, i, n = [], 0, len(options)
    while i < n:
        k = options[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= n or options[i + 1] < 2:
            break
        if k in (2, 3, 4, 8):
            kinds.append(k)
        i += options[i + 1]
    if kinds == [2, 3, 8, 4]:
        return "apple"
    if kinds == [2, 4, 8, 3]:
        return "" if ttl > 64 else "android" if window == 65535 else "linux"
    if kinds == [2, 3, 4] or ttl > 64 and kinds == [2, 3, 4, 8]:
        return "windows"
    return ""


def bpf(v6):
    """The kernel hands over only the first packets of incoming connections."""
    import ctypes
    ins = lambda c, jt, jf, k: struct.pack("HBBI", c, jt, jf, k)
    if v6:
        code = [ins(0x30, 0, 0, 0xFFFFF004), ins(0x15, 6, 0, 4), ins(0x30, 0, 0, 6), ins(0x15, 0, 4, 6), ins(0x30, 0, 0, 53),
                ins(0x54, 0, 0, 0x12), ins(0x15, 0, 1, 2), ins(0x06, 0, 0, 160), ins(0x06, 0, 0, 0)]
    else:
        code = [ins(0x30, 0, 0, 0xFFFFF004), ins(0x15, 9, 0, 4), ins(0x30, 0, 0, 9), ins(0x15, 0, 7, 6), ins(0x28, 0, 0, 6),
                ins(0x45, 5, 0, 0x1FFF), ins(0xB1, 0, 0, 0), ins(0x50, 0, 0, 13), ins(0x54, 0, 0, 0x12), ins(0x15, 0, 1, 2),
                ins(0x06, 0, 0, 160), ins(0x06, 0, 0, 0)]
    buf = ctypes.create_string_buffer(b"".join(code))
    return struct.pack("HL", len(code), ctypes.addressof(buf)), buf


class Systems(threading.Thread):
    """Remembers for every address which systems opened connections to the ports of Xray, and from which source ports."""
    MOST = 40000

    def __init__(self):
        super().__init__(daemon=True)
        self.ports, self.seen, self.lock, self.works = frozenset(), {}, threading.Lock(), False

    def run(self):
        while True:
            try:
                self.listen()
            except OSError as e:      # not allowed here (a container): devices are then named by their app only
                self.works = False
                print("systems:", e, flush=True)
                time.sleep(600)

    def listen(self):
        socks = []
        try:
            for proto, v6 in ((0x0800, False), (0x86DD, True)):
                s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(proto))
                socks.append(s)
                prog, keep = bpf(v6)
                s.setsockopt(socket.SOL_SOCKET, 26, prog)      # SO_ATTACH_FILTER
                self.drain(s)                                  # what came in before the filter was there
            self.works = True
            begin, count = time.monotonic(), 0
            while True:
                for s in select.select(socks, [], [], 5)[0]:
                    self.packet(s.recv(160))
                    count += 1
                if count >= 2000:
                    took = time.monotonic() - begin
                    if took < 2:      # a flood, or a very busy server: a part of the packets says enough
                        time.sleep(4)
                        for s in socks:
                            self.drain(s)
                    begin, count = time.monotonic(), 0
        finally:
            for s in socks:
                s.close()

    @staticmethod
    def drain(s):
        s.setblocking(False)
        try:
            for _ in range(100000):
                s.recv(1)
        except BlockingIOError:
            pass
        s.setblocking(True)

    def packet(self, p):
        try:
            if p[0] >> 4 == 4:
                h, ttl, src = (p[0] & 15) * 4, p[8], socket.inet_ntoa(p[12:16])
            else:
                h, ttl, src = 40, p[7], clean_ip(socket.inet_ntop(socket.AF_INET6, p[8:24]))
            sport, dport = struct.unpack(">HH", p[h:h + 4])
            if dport not in self.ports:
                return
            system = system_of(ttl, struct.unpack(">H", p[h + 14:h + 16])[0], p[h + 20:h + (p[h + 12] >> 4) * 4])
        except (IndexError, struct.error, ValueError):
            return
        if not system:
            return
        with self.lock:
            if len(self.seen) > self.MOST and src not in self.seen:
                return
            x = self.seen.setdefault(src, {}).setdefault(system, {})
            if len(x) >= 64:
                for k in sorted(x, key=x.get)[:32]:
                    del x[k]
            x[sport] = time.time()

    def forget(self, keep, now):
        """Addresses that are not connected and were not seen for half an hour."""
        with self.lock:
            for ip in [i for i, f in self.seen.items() if i not in keep and max(max(x.values()) for x in f.values()) < now - 1800]:
                del self.seen[ip]
            if len(self.seen) > self.MOST:
                for ip in [i for i in self.seen if i not in keep]:
                    del self.seen[ip]

    def of(self, ips):
        """{address: [systems]} that are connected now."""
        with self.lock:
            some = {i: {f: dict(x) for f, x in self.seen[i].items()} for i in ips if i in self.seen}
        out = {i: list(f) for i, f in some.items()}
        many = {i for i, f in out.items() if len(f) > 1}
        if many:      # two kinds behind one address: the ones that still hold a connection
            alive = open_ports(many)
            now = time.time()
            for i in many:
                got = [f for f, x in some[i].items() if any((i, p) in alive for p in x) or max(x.values()) > now - 15]
                out[i] = got or [max(some[i], key=lambda f: max(some[i][f].values()))]
        return out


def open_ports(ips):
    """(address, source port) of the open connections from these addresses."""
    want, out = {}, set()
    for ip in ips:
        if ":" in ip:
            b = socket.inet_pton(socket.AF_INET6, ip)
            want["".join(b[i:i + 4][::-1].hex().upper() for i in range(0, 16, 4))] = ip
        else:
            h = socket.inet_aton(ip)[::-1].hex().upper()
            want[h] = want["0000000000000000FFFF0000" + h] = ip
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    x = line.split(None, 4)
                    a, _, p = x[2].partition(":")
                    if x[3] == "01" and a in want:
                        out.add((want[a], int(p, 16)))
        except (OSError, IndexError, ValueError):
            pass
    return out


SYSTEMS_SEEN = Systems()
FAMILY = {"iOS": "apple", "iPadOS": "apple", "macOS": "apple", "Android": "android", "Windows": "windows", "Linux": "linux", "Router": "linux"}


def same_system(a, b):
    return not a or not b or a == b or {a, b} == {"android", "linux"}


# ---------------------------------------------------------------- devices
APPLE = {"10,1": "8", "10,4": "8", "10,2": "8 Plus", "10,5": "8 Plus", "10,3": "X", "10,6": "X", "11,2": "XS", "11,4": "XS Max", "11,6": "XS Max", "11,8": "XR",
         "12,1": "11", "12,3": "11 Pro", "12,5": "11 Pro Max", "12,8": "SE", "13,1": "12 mini", "13,2": "12", "13,3": "12 Pro", "13,4": "12 Pro Max",
         "14,4": "13 mini", "14,5": "13", "14,2": "13 Pro", "14,3": "13 Pro Max", "14,6": "SE", "14,7": "14", "14,8": "14 Plus", "15,2": "14 Pro",
         "15,3": "14 Pro Max", "15,4": "15", "15,5": "15 Plus", "16,1": "15 Pro", "16,2": "15 Pro Max", "17,1": "16 Pro", "17,2": "16 Pro Max",
         "17,3": "16", "17,4": "16 Plus", "17,5": "16e", "18,1": "17 Pro", "18,2": "17 Pro Max", "18,3": "17", "18,4": "Air"}
APPS = [(re.compile(p, re.I), name, system) for p, name, system in (
    (r"\bhapp\b", "Happ", ""), (r"v2raytun", "v2RayTun", ""), (r"v2rayng", "v2rayNG", "Android"), (r"v2rayn\b", "v2rayN", "Windows"),
    (r"streisand", "Streisand", "iOS"), (r"shadowrocket", "Shadowrocket", "iOS"), (r"v2box", "V2Box", ""), (r"hiddify", "Hiddify", ""),
    (r"nekobox", "NekoBox", "Android"), (r"nekoray", "NekoRay", "Windows"), (r"\bhusi\b", "husi", "Android"), (r"exclave", "Exclave", "Android"),
    (r"throne", "Throne", ""), (r"karing", "Karing", ""), (r"flclash", "FlClash", ""), (r"clash-?verge", "Clash Verge", ""),
    (r"clash-?meta", "Clash Meta", "Android"), (r"mihomo", "Mihomo", ""), (r"\bstash\b", "Stash", "iOS"), (r"\bsurge\b", "Surge", "iOS"),
    (r"\bloon\b", "Loon", "iOS"), (r"quantumult", "Quantumult", "iOS"), (r"foxray", "FoXray", "iOS"), (r"npv|napsternet", "NapsternetV", ""),
    (r"mahsang", "MahsaNG", "Android"), (r"\bSFA\b", "sing-box", "Android"), (r"\bSFI\b", "sing-box", "iOS"), (r"\bSF[MT]\b", "sing-box", "macOS"),
    (r"sing-?box", "sing-box", ""), (r"\bclash\b", "Clash", ""), (r"passwall|openwrt|openclash", "OpenWrt", "Router"), (r"amnezia", "Amnezia", ""),
    (r"wireguard", "WireGuard", ""))]
SYSTEMS = ((r"ipad", "iPadOS"), (r"iphone|\bios\b", "iOS"), (r"android", "Android"), (r"windows|win(?:64|32|11|10)\b", "Windows"),
           (r"mac ?os|macintosh|\bosx\b", "macOS"), (r"cfnetwork|darwin", "iOS"), (r"linux|ubuntu|x11", "Linux"))


def device_of(ua, os_="", ver="", model=""):
    """What an app says about itself when it fetches the subscription; web is True for a browser."""
    ua, os_, ver, model = (re.sub(r"[\x00-\x1f<>]", "", str(x or "")).strip()[:n] for x, n in ((ua, 300), (os_, 30), (ver, 20), (model, 50)))
    app, system = next(((n, s) for p, n, s in APPS if p.search(ua)), ("", ""))
    text = os_ or ua
    found = next((n for p, n in SYSTEMS if re.search(p, text, re.I)), "") or (next((n for p, n in SYSTEMS if re.search(p, ua, re.I)), "") if os_ else "")
    system = found or system
    web = not app and ua.startswith("Mozilla/")
    if not app and not web and not os_ and not model:
        m = re.match(r"([A-Za-z][\w .-]{1,24})/", ua)
        if not m or re.match(r"(?:curl|wget|python|go-http|okhttp|axios|node|java|dart|guzzle)", m.group(1), re.I):
            return None
        app = m.group(1)
    if not ver:
        m = re.search(r"Android (\d+(?:\.\d+)?)", ua) or re.search(r"OS (\d+(?:_\d+)?)[_\d]* like Mac", ua)
        ver = m.group(1).replace("_", ".") if m else ""
    m = re.search(r"\biPhone(\d\d,\d)\b", model) or re.search(r"\biPhone(\d\d,\d)\b", ua)
    if m:
        model = "iPhone " + APPLE.get(m.group(1), "")
    if not model.strip():
        m = re.search(r"Android [\d.]+; (?:[a-z]{2}-[a-z]{2}; )?([^;)]{2,40}?)(?: Build|;|\))", ua)
        model = m.group(1).strip() if m and m.group(1).strip() not in ("K", "wv", "Mobile", "U") else ""
        if not model and system in ("iOS", "iPadOS") and web:
            model = "iPad" if system == "iPadOS" else "iPhone"
    return {"app": app, "os": system, "ver": ver, "model": model.strip(), "web": web}


# ---------------------------------------------------------------- the file
def connect(readonly=False):
    if readonly:
        con = sqlite3.connect(f"file:{SESS_DB}?mode=ro", uri=True, timeout=5)
    else:
        con = sqlite3.connect(SESS_DB, timeout=10)
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.executescript("""
            CREATE TABLE IF NOT EXISTS conn (id INTEGER PRIMARY KEY, email TEXT NOT NULL COLLATE NOCASE, ip TEXT NOT NULL, a INTEGER NOT NULL, b INTEGER NOT NULL, tun INTEGER NOT NULL DEFAULT 0, sys TEXT NOT NULL DEFAULT '');
            CREATE INDEX IF NOT EXISTS conn_email ON conn (email, b);
            CREATE INDEX IF NOT EXISTS conn_b ON conn (b);
            CREATE TABLE IF NOT EXISTS day (email TEXT NOT NULL COLLATE NOCASE, d INTEGER NOT NULL, s INTEGER NOT NULL, PRIMARY KEY (email, d)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS ban (email TEXT NOT NULL COLLATE NOCASE, ip TEXT NOT NULL, a INTEGER NOT NULL, e INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 0, lim INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (email, ip, a)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS dev (sub TEXT NOT NULL, k TEXT NOT NULL, ip TEXT NOT NULL, app TEXT, os TEXT, ver TEXT, model TEXT, web INTEGER, a INTEGER, b INTEGER, PRIMARY KEY (sub, k, ip)) WITHOUT ROWID;
        """)
        if "sys" not in {r[1] for r in con.execute("PRAGMA table_info(conn)")}:     # from the first test version, which also took browsers for devices
            with con:
                con.execute("ALTER TABLE conn ADD COLUMN sys TEXT NOT NULL DEFAULT ''")
                con.execute("DELETE FROM dev WHERE web = 1")
        try:
            os.chmod(SESS_DB, 0o600)
        except OSError:
            pass
    return con


def panel():
    return sqlite3.connect(f"file:{PANEL_DB}?mode=ro", uri=True, timeout=5)


_TZ = {"at": 0.0, "tz": None}


def zone():
    """The time zone of the panel's settings; a day starts at midnight there."""
    if time.time() - _TZ["at"] > 600:
        tz = None
        try:
            con = panel()
            try:
                r = con.execute("SELECT value FROM settings WHERE key = 'timeLocation'").fetchone()
            finally:
                con.close()
            if r and r[0] and r[0] != "Local":
                from zoneinfo import ZoneInfo
                tz = ZoneInfo(r[0])
        except Exception:   # an unknown zone, or no list of zones on this system
            tz = None
        _TZ.update(at=time.time(), tz=tz)
    return _TZ["tz"]


def day_of(t):
    d = datetime.fromtimestamp(t, zone())
    return d.year * 10000 + d.month * 100 + d.day


# ---------------------------------------------------------------- the tracker
class Tracker:
    def __init__(self):
        self.open = {}       # (client, address, system) -> [row, from, until, behind a tunnel, changed]
        self.last = {}       # client -> when it was seen last
        self.days = {}       # (client, day) -> seconds not written yet
        self.devs = {}       # (sub, key, address) -> device, from, until
        self.bare = {}       # client -> how often in a row it was online without an address
        self.pos, self.mine, self.swept = None, {}, 0
        self.ban_pos, self.ban_seen, self.held = {}, 0, set()
        self.saved = self.pruned = self.tun_at = 0.0
        self.tunnels, self.limits = set(), None

    def restore(self, con, now):
        for i, mail, ip, a, b, tun, kind in con.execute("SELECT id, email, ip, a, b, tun, sys FROM conn WHERE b >= ?", (int(now) - GAP,)):
            self.open[(mail, ip, kind)] = [i, a, b, tun, False]
            self.last[mail] = max(b, self.last.get(mail, 0))

    def known_tunnels(self, now):
        """Addresses the admin entered as tunnels, and the ones of Over-Tun."""
        if now - self.tun_at < 60:
            return self.tunnels
        self.tun_at, out, cfg = now, set(), {}
        try:
            con = sqlite3.connect(f"file:{LIMIT_DB}?mode=ro", uri=True, timeout=2)
            try:
                r = con.execute("SELECT v FROM iplimit_kv WHERE k = 'settings'").fetchone()
            finally:
                con.close()
            cfg = json.loads(r[0]) if r else {}
            out |= {str(x).strip() for x in cfg.get("tunnel_ips") or []}
        except (sqlite3.Error, ValueError, AttributeError, TypeError):
            pass
        try:
            if cfg.get("auto_detect_overtun", True):
                if self.limits is None:
                    spec = importlib.util.spec_from_file_location("ov_iplimit", LIMIT_PY)
                    self.limits = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(self.limits)
                out |= self.limits.overtun_peer_ips()
        except (OSError, AttributeError, ImportError):
            pass
        self.tunnels = out
        return out

    def look(self, now):
        """(client, address) of everybody who is connected; the address is empty when only the traffic was seen."""
        seen, counted = {}, {}
        try:
            on = xray_online(api_port())
        except (OSError, ValueError, KeyError):
            on = None
        con = panel()
        try:
            ms = int(now * 1000)
            fresh = {r[0] for r in con.execute("SELECT email FROM client_traffics WHERE last_online > ? OR (last_online > ? AND last_online < 100000000000)", (ms - 25000, int(now) - 25)) if r[0]}
        except sqlite3.Error:
            fresh = set()
        finally:
            con.close()
        for mail, ips in (on or {}).items():
            for ip in ips:
                counted.setdefault(ip, set()).add(mail)
        tun = self.known_tunnels(now)
        for mail, ips in (on or {}).items():   # mobile operators put many customers behind one address, so only one that carries a good part of everybody is a tunnel
            for ip in ips:
                if not is_private(ip) or ip not in ("127.0.0.1", "::1"):
                    seen[(mail, ip)] = 1 if ip in tun or (len(counted[ip]) >= 5 and len(counted[ip]) * 4 >= len(on)) else 0
        have = {m for m, _ in seen}
        for mail in fresh - have:
            # between two questions a connection can open and close; only somebody who stays without an address comes through a local tunnel
            if any(k[1] and self.open[k][2] > now - 90 for k in self.mine.get(mail, ())):
                continue
            n = self.bare[mail] = self.bare.get(mail, 0) + 1
            if n >= 3 or (mail, "", "") in self.open:
                seen[(mail, "")] = 1 if on is not None else 0
        for mail in [m for m in self.bare if m in have or m not in fresh]:
            del self.bare[mail]
        return seen

    def kinds(self, seen, now):
        """The same with the system of the device; a phone and a computer behind one address become two."""
        out, users = {}, {}
        for (mail, ip), tun in seen.items():
            if ip and not tun:
                users[ip] = users.get(ip, 0) + 1
        found = SYSTEMS_SEEN.of(users)
        for (mail, ip), tun in seen.items():
            kinds = found.get(ip, []) if not tun else []
            before = [k for k in self.mine.get(mail, ()) if k[1] == ip and now - self.open[k][2] <= GAP]
            if len(kinds) > 1 and users[ip] > 1:      # several customers and several kinds: nobody can say who has which
                had = [k[2] for k in before if k[2] in kinds]
                kinds = had[:1]
            if not kinds:                             # nothing new was heard: it is what it was
                late = max((self.open[k][2] for k in before), default=0)
                kinds = [k[2] for k in before if self.open[k][2] == late] or [""]
            else:
                old = (mail, ip, "")
                if old in before and (mail, ip, kinds[0]) not in self.open:
                    self.open[(mail, ip, kinds[0])] = self.open.pop(old)     # now it is known what it is
            for kind in kinds:
                out[(mail, ip, kind)] = tun
        if now - self.swept > 300:
            self.swept = now
            SYSTEMS_SEEN.forget({ip for _, ip in seen}, now)
        return out

    def tick(self, now):
        now = int(now)
        self.mine = {}
        for k in self.open:
            self.mine.setdefault(k[0], []).append(k)
        seen, who = self.kinds(self.look(now), now), set()
        for key, tun in seen.items():
            s = self.open.get(key)
            if s and now - s[2] <= GAP:
                s[2], s[4], s[3] = now, True, max(s[3], tun)
            else:
                self.open[key] = [None, now, now, tun, True]
            who.add(key[0])
        for mail in who:
            was = self.last.get(mail, 0)
            if 0 < now - was <= GAP:
                k = (mail, day_of(now))
                self.days[k] = self.days.get(k, 0) + now - was
            self.last[mail] = now
        self.read_log(now)
        self.read_bans(now)
        if now - self.saved >= SAVE:
            self.save(now)

    def read_bans(self, now):
        """Who is limited: one address by the user limit of the panel (fail2ban writes it down), or the whole client by the tunnel limit."""
        rows = []
        for path in ban_logs():
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            pos = self.ban_pos.get(path)
            pos = max(0, size - (1 << 20)) if pos is None else 0 if size < pos else pos
            if size == pos:
                self.ban_pos[path] = pos
                continue
            with open(path, "rb") as f:
                f.seek(pos)
                data = f.read(1 << 20)
            cut = data.rfind(b"\n") + 1
            self.ban_pos[path] = pos + cut
            for line in data[:cut].decode("utf-8", "replace").splitlines():
                m = BAN_RE.match(line)
                if m:
                    at = int(time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")))
                    rows.append((at, m.group(2) == "BAN", m.group(3).strip(), clean_ip(m.group(4)), int(m.group(5) or 0), 0, 0))
        held = {}
        try:
            con = sqlite3.connect(f"file:{LIMIT_DB}?mode=ro", uri=True, timeout=2)
            try:
                held = {str(r[0]).lower(): (int(r[1]), int(r[2])) for r in con.execute("SELECT email, last_check, paused_until FROM client_strikes WHERE paused_until > ?", (now,))}
                for i, mail, n, lim, act, at in con.execute("SELECT id, email, detected_users, limit_ip, action, created_at FROM violation_logs WHERE id > ? ORDER BY id", (self.ban_seen,)):
                    self.ban_seen = i
                    m = re.fullmatch(r"paused_(\d+)s", str(act))
                    if m or act == "disabled":
                        rows.append((int(at), True, str(mail), "", int(m.group(1)) if m else 10 * FOREVER, int(n or 0), int(lim or 0)))
            finally:
                con.close()
        except (sqlite3.Error, ValueError, TypeError):
            pass
        if not rows and set(held) == self.held:
            return
        con = connect()
        try:
            with con:
                for at, on, mail, ip, secs, n, lim in sorted(rows, key=lambda r: r[0]):
                    if on:   # limited again before the first time was over: one restriction, not two
                        con.execute("UPDATE ban SET e = ? WHERE email = ? AND ip = ? AND a < ? AND e > ?", (at, mail, ip, at, at))
                        con.execute("INSERT OR IGNORE INTO ban (email, ip, a, e, n, lim) VALUES (?, ?, ?, ?, ?, ?)", (mail, ip, at, at + secs, n, lim))
                    else:
                        con.execute("UPDATE ban SET e = ? WHERE email = ? AND ip = ? AND a <= ? AND e > ?", (at, mail, ip, at, at))
                for mail, (at, until) in held.items():
                    if not con.execute("SELECT 1 FROM ban WHERE email = ? AND ip = '' AND e > ?", (mail, now)).fetchone():
                        con.execute("INSERT OR IGNORE INTO ban (email, ip, a, e) VALUES (?, '', ?, ?)", (mail, min(at, now), until))
                for (mail,) in con.execute("SELECT email FROM ban WHERE ip = '' AND e > ?", (now,)).fetchall():
                    if mail.lower() not in held:   # let go before its time, by the admin
                        con.execute("UPDATE ban SET e = ? WHERE email = ? AND ip = '' AND e > ?", (now, mail, now))
        finally:
            con.close()
        self.held = set(held)

    def read_log(self, now):
        try:
            size = os.path.getsize(SUB_LOG)
        except OSError:
            return
        if self.pos is None:
            self.pos = max(0, size - 262144)
        if size < self.pos:
            self.pos = 0
        if size == self.pos:
            return
        with open(SUB_LOG, "rb") as f:
            f.seek(self.pos)
            data = f.read(1 << 20)
        cut = data.rfind(b"\n") + 1
        self.pos += cut
        for line in data[:cut].splitlines():
            try:
                j = json.loads(line)
                if str(j.get("s")) != "200":
                    continue
                sub = str(j["u"]).rstrip("/").rsplit("/", 1)[-1]
                d = device_of(j.get("a"), j.get("o"), j.get("v"), j.get("m"))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if not d or d["web"] or not 4 <= len(sub) <= 64:     # a browser that opens the page is not the device that is connected
                continue
            key = re.sub(r"\W+", "", str(j.get("h") or ""))[:24] or "|".join((d["app"] or "web", d["os"], d["model"])).lower()
            self.device(sub, key, clean_ip(j.get("ip")), d, int(float(j.get("t") or now)))
        if self.pos > 1 << 20:
            try:
                if os.path.getsize(SUB_LOG) == self.pos:   # everything is read; nginx keeps writing at the end
                    os.truncate(SUB_LOG, 0)
                    self.pos = 0
            except OSError:
                pass

    def device(self, sub, key, ip, d, at):
        ip = "" if ip in OWN or is_private(ip) and not PRIVATE_OK else ip
        x = self.devs.get((sub, key, ip))
        self.devs[(sub, key, ip)] = (d, x[1] if x else at, at)

    def save(self, now):
        con = connect()
        try:
            with con:
                for key, s in list(self.open.items()):
                    if s[4]:
                        if s[0] is None or not con.execute("SELECT 1 FROM conn WHERE id = ?", (s[0],)).fetchone():
                            s[0] = con.execute("INSERT INTO conn (email, ip, a, b, tun, sys) VALUES (?, ?, ?, ?, ?, ?)", (key[0], key[1], s[1], s[2], s[3], key[2])).lastrowid
                        else:
                            con.execute("UPDATE conn SET b = ?, tun = ?, sys = ? WHERE id = ?", (s[2], s[3], key[2], s[0]))
                        s[4] = False
                    if now - s[2] > GAP:
                        del self.open[key]
                con.executemany("INSERT INTO day (email, d, s) VALUES (?, ?, ?) ON CONFLICT (email, d) DO UPDATE SET s = s + excluded.s", [(m, d, n) for (m, d), n in self.days.items()])
                self.days.clear()
                if self.devs:
                    p = panel()
                    try:
                        subs = {r[0] for r in p.execute("SELECT DISTINCT sub_id FROM clients WHERE sub_id <> ''")}
                    finally:
                        p.close()
                    con.executemany("""INSERT INTO dev (sub, k, ip, app, os, ver, model, web, a, b) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (sub, k, ip) DO UPDATE SET b = excluded.b, ver = excluded.ver, app = excluded.app""",
                                    [(s, k, ip, d["app"], d["os"], d["ver"], d["model"], int(d["web"]), a, b) for (s, k, ip), (d, a, b) in self.devs.items() if s in subs])
                    self.devs.clear()
                if now - self.pruned > 3600:
                    self.prune(con, now)
                    self.pruned = now
            self.saved = now
        finally:
            con.close()
        for m in [m for m, t in self.last.items() if now - t > GAP]:
            del self.last[m]

    @staticmethod
    def prune(con, now):
        con.execute("DELETE FROM conn WHERE b < ?", (now - DAYS * 86400,))
        con.execute("DELETE FROM ban WHERE e < ?", (now - DAYS * 86400,))
        con.execute("DELETE FROM dev WHERE b < ?", (now - 90 * 86400,))
        con.execute("DELETE FROM day WHERE d < ?", (day_of(now - (DAYS + 5) * 86400),))
        for (mail,) in con.execute("SELECT email FROM conn GROUP BY email HAVING COUNT(*) > ?", (ROWS,)).fetchall():
            con.execute("DELETE FROM conn WHERE email = ? AND id NOT IN (SELECT id FROM conn WHERE email = ? ORDER BY b DESC LIMIT ?)", (mail, mail, ROWS))
        p = panel()
        try:
            there = {str(r[0]).lower() for r in p.execute("SELECT email FROM clients")}
        finally:
            p.close()
        if there:
            for t in ("conn", "day", "ban"):
                gone = [(m,) for (m,) in con.execute(f"SELECT DISTINCT email FROM {t}").fetchall() if m.lower() not in there]
                con.executemany(f"DELETE FROM {t} WHERE email = ?", gone)


BAN_RE = re.compile(r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)\s+(BAN|UNBAN)\s+\[Email\] = (.+?) \[IP\] = (\S+) (?:banned for (\d+)|unbanned)")
_BAN = {"key": None, "files": ()}


def ban_logs():
    try:
        key = os.stat(BAN_ACTION).st_mtime_ns
    except OSError:
        key = 0
    if _BAN["key"] != key:
        files = []
        if key:
            with open(BAN_ACTION, encoding="utf-8", errors="replace") as f:
                files = re.findall(r">>\s*(/\S+)", f.read())
        _BAN.update(key=key, files=tuple(dict.fromkeys(files or BAN_LOGS)))
    return _BAN["files"]


def limited():
    """{client: until} of everybody who is limited now (the list in the panel shows it next to the name)."""
    if not os.path.isfile(SESS_DB):
        return {}
    con = connect(True)
    try:
        return dict(con.execute("SELECT email, MAX(e) FROM ban WHERE e > ? GROUP BY email", (int(time.time()),)).fetchall())
    except sqlite3.Error:
        return {}
    finally:
        con.close()


PRIVATE_OK = os.environ.get("OV_PRIVATE_OK") == "1"   # for tests in a local network


def loop(own=()):
    OWN.update(x for x in own if x)
    t = Tracker()
    ready = False
    if not SYSTEMS_SEEN.is_alive():
        SYSTEMS_SEEN.start()
    while True:
        begin = time.monotonic()
        try:
            if not ready:
                con = connect()
                try:
                    t.restore(con, time.time())
                finally:
                    con.close()
                if os.path.isdir(os.path.dirname(SUB_LOG)):
                    os.close(os.open(SUB_LOG, os.O_WRONLY | os.O_CREAT, 0o640))
                    os.chmod(SUB_LOG, 0o640)
                ready = True
            t.tick(time.time())
        except Exception as e:
            print("sessions:", type(e).__name__, e, flush=True)
            time.sleep(20)
        time.sleep(max(1.0, TICK - (time.monotonic() - begin)))


# ---------------------------------------------------------------- the report
def hide(ip):
    if ":" in ip:
        return ":".join(ip.split(":")[:2]) + ":…"
    p = ip.split(".")
    return f"{p[0]}.{p[1]}.x.x" if len(p) == 4 else ip


def report(emails=(), sub="", mask=False, rows=80):
    """Everything about one client: connected now, the time of every day, its devices and the last connections."""
    now = int(time.time())
    out = {"ok": True, "now": now, "online": False, "limit": 0, "since": 0, "last": 0, "today": 0, "week": 0, "month": 0, "days": [], "devices": [], "log": [], "limits": []}
    emails = [str(e) for e in emails if e]
    con = panel()
    try:
        q = "SELECT email, sub_id, limit_ip, created_at FROM clients WHERE "
        rs = con.execute(q + "sub_id = ?", (sub,)).fetchall() if sub and not emails else [r for e in emails[:20] for r in con.execute(q + "email = ? COLLATE NOCASE", (e,))]
        subs = {r[1] for r in rs if r[1]}
        hw = []
        try:
            for s in subs:
                hw += con.execute("SELECT hwid_hash, device_os, os_version, device_model, user_agent, first_seen, last_seen FROM client_hwids WHERE sub_id = ?", (s,)).fetchall()
        except sqlite3.Error:
            pass
    finally:
        con.close()
    if rs:
        emails = [r[0] for r in rs]
        out["limit"] = max(int(r[2] or 0) for r in rs)
        born = [int(r[3] or 0) for r in rs]
        out["since"] = min((b // 1000 if b > 10 ** 11 else b) for b in born)
    if not emails or not os.path.isfile(SESS_DB):
        return out
    con = connect(True)
    try:
        marks = ",".join("?" * len(emails))
        # a name can be given again after its client was deleted: what is older than this client is not its own
        conn = con.execute(f"SELECT ip, a, b, tun, sys FROM conn WHERE email IN ({marks}) AND b >= ? ORDER BY b DESC, a DESC LIMIT 600", (*emails, out["since"] - 60 if out["since"] else 0)).fetchall()
        bans = con.execute(f"SELECT ip, a, e, n, lim FROM ban WHERE email IN ({marks}) AND e >= ? ORDER BY a DESC LIMIT 60", (*emails, out["since"] - 60 if out["since"] else 0)).fetchall()
        first = day_of(now - (DAYS - 1) * 86400)
        days = dict(con.execute(f"SELECT d, SUM(s) FROM day WHERE email IN ({marks}) AND d >= ? GROUP BY d", (*emails, max(first, day_of(out["since"]) if out["since"] else 0))).fetchall())
        dev = []
        for s in subs:
            dev += con.execute("SELECT k, ip, app, os, ver, model, a, b FROM dev WHERE sub = ? AND web = 0 ORDER BY b DESC LIMIT 300", (s,)).fetchall()
    finally:
        con.close()
    known = {}
    for k, ip, app, system, ver, model, a, b in dev:
        d = known.setdefault(k, {"app": app or "", "os": system or "", "ver": ver or "", "model": model or "", "ips": {}, "b": 0})
        d["ips"][ip] = max(b, d["ips"].get(ip, 0))
        d["b"] = max(d["b"], b)
    if not known:   # the panel's own list of devices (apps that send an id), when nothing else is known
        for h, system, ver, model, ua, a, b in hw:
            d = device_of(ua, system, ver, model)
            if d and not d["web"]:
                known["hw" + str(h)[:12]] = dict(d, ips={}, b=int(b or 0) // 1000 if int(b or 0) > 10 ** 11 else int(b or 0))
    recent = [k for k in known if known[k]["b"] > now - 45 * 86400] or list(known)

    # Which device was it? Its system is known from the connection itself, so only a device with this system can be it: the one that
    # fetched the subscription from this address, or from the same network, or the only one of its kind. And one device is not in two
    # places at once, so a second address at the same time is somebody else.
    net = lambda ip: ".".join(ip.split(".")[:2]) if "." in ip else ":".join(ip.split(":")[:2])
    exact, near = {}, {}
    for k, d in known.items():
        for ip in d["ips"]:
            if ip:
                exact.setdefault(ip, []).append(k)
                near.setdefault(net(ip), set()).add(k)
    held, owner = {}, {}
    out_of = {ip for ip, *_ in bans if ip}   # was one too many, so it is not the device that was connected next to it

    def fits(k, ip, a, b):
        return not any(i != ip and min(b, y) - max(a, x) > (60 if ip in out_of or i in out_of else 600) for i, x, y in held.get(k, ()))

    def fit(ks, kind):
        return [k for k in ks if same_system(FAMILY.get(known[k]["os"], ""), kind)]

    for pas in (0, 1):
        for n, (ip, a, b, tun, kind) in sorted(enumerate(conn), key=lambda x: x[1][1]):
            if n in owner:
                continue
            if not pas:
                here = fit(exact.get(ip, ()), kind) if ip and not tun else ()
                if not here:
                    continue
                k = min(here, key=lambda k: abs(known[k]["ips"][ip] - b))
            else:
                same, only = fit(near.get(net(ip), ()), kind) if ip and not tun else (), fit(recent, kind)
                tries = (same if len(same) == 1 else []) + (only if len(only) == 1 else [])
                k = next((k for k in tries if fits(k, ip, a, b)), None)
                if k is None:
                    g = ("sys", kind) if kind else ("net", net(ip))
                    k = ("ip", "") if tun or not ip else g if fits(g, ip, a, b) else ("ip", ip, kind)
            owner[n] = k
            held.setdefault(k, []).append((ip, a, b))

    groups, log = {}, []
    for n, (ip, a, b, tun, kind) in enumerate(conn):
        k = owner[n]
        g = groups.setdefault(k, {"k": k, "secs": 0, "n": 0, "first": a, "last": b, "live": False, "ips": {}, "tun": 0, "sys": "", "sure": False})
        g["sys"], g["sure"] = g["sys"] or kind, g["sure"] or bool(kind) or ip in (known.get(k) or {}).get("ips", ())
        g["secs"] += max(TICK, b - a)
        g["n"] += 1
        g["first"], g["last"] = min(g["first"], a), max(g["last"], b)
        g["live"] = g["live"] or now - b <= LIVE
        g["tun"] = max(g["tun"], tun)
        if ip:
            g["ips"][ip] = max(b, g["ips"].get(ip, 0))
        log.append((k, ip, a, b, tun))
    # a limited device was connected a moment before, so it is known already; if not, it gets a line of its own
    by_ip = {}
    for n, (ip, a, b, tun, kind) in enumerate(conn):
        if ip:
            by_ip.setdefault(ip, owner[n])
    kept = []
    for ip, a, e, n, lim in bans:
        k = None
        if ip:
            k = by_ip.get(ip) or (max(exact[ip], key=lambda k: known[k]["b"]) if ip in exact else ("net", net(ip)) if ("net", net(ip)) in groups else ("ip", ip))
            g = groups.setdefault(k, {"k": k, "secs": 0, "n": 0, "first": a, "last": a, "live": False, "ips": {ip: a}, "tun": 0, "sys": "", "sure": True})
            if e > now:
                g["until"], g["held"] = max(e, g.get("until", 0)), a
        kept.append((k, ip, a, e, n, lim))
    order = sorted(groups, key=lambda x: (not groups[x]["live"], not groups[x].get("until"), -groups[x]["last"]))[:40]
    at = {x: i for i, x in enumerate(order)}
    show = hide if mask else (lambda ip: ip)
    for x in order:
        g, d = groups[x], known.get(groups[x]["k"]) or {}
        ips = [show(i) for i, _ in sorted(g["ips"].items(), key=lambda y: -y[1])]
        out["devices"].append({"app": d.get("app", ""), "os": d.get("os", "") or {"apple": "Apple", "android": "Android", "windows": "Windows", "linux": "Linux?"}.get(g["sys"], ""),
                               "ver": d.get("ver", ""), "model": d.get("model", ""), "maybe": bool(d) and not g["sure"] and not g["tun"],
                               "ips": list(dict.fromkeys(ips))[:8], "tun": g["tun"], "inner": bool(ips) and not PRIVATE_OK and all(is_private(i) for i in g["ips"]),
                               "secs": g["secs"], "n": g["n"], "first": g["first"], "last": g["last"], "live": g["live"], "until": g.get("until", 0), "held": g.get("held", 0)})
    out["log"] = [{"d": at.get(x), "ip": show(ip) if ip else "", "a": a, "b": b, "tun": tun, "live": now - b <= LIVE} for x, ip, a, b, tun in log[:rows]]
    out["limits"] = [{"d": at.get(k) if k else None, "ip": show(ip) if ip else "", "a": a, "e": e, "on": e > now, "ever": e - a > FOREVER, "n": n, "lim": lim} for k, ip, a, e, n, lim in kept]
    out["online"] = any(g["live"] for g in groups.values())
    out["last"] = max([c[2] for c in conn] or [0])
    start = datetime.fromtimestamp(now, zone())
    for i in range(DAYS - 1, -1, -1):
        d = start - timedelta(days=i)
        s = min(86400, int(days.get(d.year * 10000 + d.month * 100 + d.day, 0)))
        out["month"] += s
        if i < 7:
            out["week"] += s
        if i < 14:
            out["days"].append([d.strftime("%Y-%m-%d"), s])
        if not i:
            out["today"] = s
    # the first half minute is not written into the sums yet
    midnight = start.hour * 3600 + start.minute * 60 + start.second
    fresh = max([min(c[2] - c[1], midnight) for c in conn if now - c[2] <= LIVE] or [0]) if out["today"] < 60 else 0
    for x in ("today", "week", "month"):
        out[x] = max(out[x], fresh, 1 if out["online"] else 0)
    return out


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "report":
        print(json.dumps(report([sys.argv[2]]), ensure_ascii=False, indent=1))
    elif len(sys.argv) > 1 and sys.argv[1] == "watch":
        loop()
    else:
        print(__doc__.strip())
