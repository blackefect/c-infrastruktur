#!/usr/bin/env python3
"""PVE Cloud Appliance - backend.

Runs inside its own guest and manages any number of Proxmox VE clusters and
standalone hosts ("connections"), similar to a vCenter Server Appliance:

* own single sign-on (users, groups, roles, permissions on inventory objects, TOTP),
* an API gateway: /api2/json/* is forwarded to the right host with the user's
  own API token, so Proxmox VE itself enforces and filters every request,
* synchronisation of the SSO directory to all hosts, tenants with limits,
  placement, migration between hosts and HA for the appliance itself.

Only the Python standard library is used.
"""

import base64
import concurrent.futures
import contextlib
import gzip
import hashlib
import hmac
import http.client
import json
import logging
import mimetypes
import os
import re
import select
import secrets
import signal
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "2.4.0"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP_DIR)  # python3 -I does not add the script directory

# pylint: disable=wrong-import-position
import appliance as appliance_mod  # noqa: E402
import inventory as inventory_mod  # noqa: E402
import pfsense  # noqa: E402
import pve  # noqa: E402
import sso as sso_mod  # noqa: E402
import tenancy  # noqa: E402
from common import ApiError, JsonFile, latin1, now, q, read_secret_file, truthy, write_file  # noqa: E402
from pve import PveError  # noqa: E402

CONFIG_FILE = os.environ.get("PVE_CLOUD_CONFIG", "/etc/pve-cloud/config.json")

DEFAULT_FLAVORS = [
    {"id": "xs", "name": "XS", "cores": 1, "memory": 1024, "disk": 10},
    {"id": "s", "name": "S", "cores": 1, "memory": 2048, "disk": 20},
    {"id": "m", "name": "M", "cores": 2, "memory": 4096, "disk": 40},
    {"id": "l", "name": "L", "cores": 4, "memory": 8192, "disk": 80},
    {"id": "xl", "name": "XL", "cores": 8, "memory": 16384, "disk": 160},
]

DEFAULT_CONFIG = {
    "listen": "::",
    "port": 443,
    "cert": "/etc/pve-cloud/tls/cert.pem",
    "key": "/etc/pve-cloud/tls/key.pem",
    "tls_san": [],
    "http_port": 0,
    "public_port": 443,
    "webroot": os.path.join(APP_DIR, "www"),
    "state_dir": os.environ.get("STATE_DIRECTORY", "/var/lib/pve-cloud"),
    "setup_code_file": "",
    "brand": "PVE Cloud",
    "login_max_failures": 10,
    "login_window": 600,
    "hsts": False,
    "debug": False,
    "flavors": DEFAULT_FLAVORS,
}

log = logging.getLogger("pve-cloud")


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with contextlib.suppress(FileNotFoundError), open(CONFIG_FILE, "r", encoding="utf-8") as fh:
            cfg.update({k: v for k, v in json.load(fh).items() if k in DEFAULT_CONFIG})
    except Exception as exc:  # noqa: BLE001
        print("pve-cloud: cannot read %s: %s" % (CONFIG_FILE, exc), file=sys.stderr)
    for key in ("listen", "port", "http_port", "public_port", "brand", "state_dir", "cert", "key"):
        val = os.environ.get("PVE_CLOUD_" + key.upper())
        if val:
            cfg[key] = int(val) if key.endswith("port") else val
    if not cfg["setup_code_file"]:
        cfg["setup_code_file"] = os.path.join(cfg["state_dir"], "setup-code")
    return cfg


CFG = load_config()
BUFFER_LIMIT = 1 << 20
CHUNK = 64 * 1024
UP_TIMEOUT = 600
COOKIE = "PVECloudAuth"

HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "proxy-connection", "te", "trailer", "trailers", "transfer-encoding", "upgrade",
}
DROP_HEADERS = HOP_HEADERS | {
    "host", "content-length", "cookie", "authorization", "csrfpreventiontoken", "x-pve-connection",
    "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded", "origin", "referer",
}
STATIC_PROXY = ("/novnc/", "/xtermjs/")
STATIC_PROXY_FILES = {"/qrcode.min.js"}
TASK_OK = ("OK", "WARNINGS")  # exit status of successful Proxmox VE tasks
TASK_POLL = 3  # seconds
CONSOLE_TYPES = {"kvm", "lxc", "shell", "upgrade", "cmd"}
API_PATH_RE = re.compile(r"^/api2/(json|extjs)(/[^?]*)?(?:\?(.*))?$")
NODE_PATH_RE = re.compile(r"^/nodes/([^/]+)(?:/.*)?$")
AGGREGATES = {"/nodes", "/cluster/resources", "/cluster/tasks", "/cluster/status", "/cluster/nextid", "/pools"}
CAP_GROUPS = {
    "vms": re.compile(r"^(VM\.|Permissions\.Modify$)"),
    "storage": re.compile(r"^(Datastore\.|Permissions\.Modify$)"),
    "nodes": re.compile(r"^(Sys\.|Permissions\.Modify$)"),
    "sdn": re.compile(r"^(SDN\.|Permissions\.Modify$)"),
    "dc": re.compile(r"^(Sys\.Audit$|Sys\.Modify$|SDN\.)"),
    "mapping": re.compile(r"^Mapping\."),
}


class QuietAbort(Exception):
    """Abort a connection without logging."""


# --------------------------------------------------------------------------
# TLS (own certificate; generated on first start)
# --------------------------------------------------------------------------
def ensure_certificate(cert, key, sans):
    if not (os.path.isfile(cert) and os.path.isfile(key)):
        appliance_mod.self_signed(cert, key, sans or [], CFG["brand"])


class TLSManager:
    CHECK_INTERVAL = 60

    def __init__(self, cert, key):
        self.paths = (cert, key)
        self._lock = threading.Lock()
        self._ctx = None
        self._stamp = None
        self._checked = time.monotonic()
        self.generation = 0
        self.reload()

    def reload(self, force=True):
        stamp = tuple((p, os.stat(p).st_mtime_ns, os.stat(p).st_size) for p in self.paths)
        if not force and stamp == self._stamp:
            return
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE
        ctx.load_cert_chain(self.paths[0], self.paths[1])
        ctx.set_alpn_protocols(["http/1.1"])
        self._ctx, self._stamp = ctx, stamp
        self.generation += 1  # connections of older generations are closed (see Handler)
        log.info("TLS certificate loaded from %s", self.paths[0])

    def context(self):
        t = time.monotonic()
        if t - self._checked > self.CHECK_INTERVAL:
            with self._lock:
                if t - self._checked > self.CHECK_INTERVAL:
                    self._checked = t
                    try:
                        self.reload(force=False)
                    except Exception as exc:  # noqa: BLE001
                        log.error("TLS reload failed: %s", exc)
        return self._ctx

    def info(self):
        try:
            with open(self.paths[0], "r", encoding="utf-8") as fh:
                pem = fh.read()
            end = "-----END CERTIFICATE-----"  # the first one is the server certificate
            return pve.describe_certificate(ssl.PEM_cert_to_DER_cert(pem.split(end)[0] + end + "\n"))
        except (OSError, ValueError) as exc:
            return {"error": str(exc)}


# --------------------------------------------------------------------------
# Login rate limiting (per client IP)
# --------------------------------------------------------------------------
class LoginLimiter:
    def __init__(self, max_failures, window):
        self.max = int(max_failures)
        self.window = int(window)
        self.lock = threading.Lock()
        self.fails = {}

    def blocked(self, ip):
        with self.lock:
            fails = self.fails.get(ip)
            while fails and time.monotonic() - fails[0] > self.window:
                fails.popleft()
            if not fails:
                self.fails.pop(ip, None)
            return self.max > 0 and bool(fails) and len(fails) >= self.max

    def failure(self, ip):
        with self.lock:
            if len(self.fails) > 20000:
                for key in list(self.fails)[:5000]:
                    self.fails.pop(key, None)
            self.fails.setdefault(ip, deque(maxlen=max(self.max, 1) * 2)).append(time.monotonic())

    def success(self, ip):
        with self.lock:
            self.fails.pop(ip, None)


# --------------------------------------------------------------------------
# Static files
# --------------------------------------------------------------------------
class StaticFiles:
    TYPES = {
        ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
        ".ico": "image/x-icon", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
        ".webmanifest": "application/manifest+json",
    }
    COMPRESSIBLE = ("text/", "application/json", "image/svg+xml", "application/manifest+json")

    def __init__(self, root):
        self.root = os.path.realpath(root)
        self.cache = {}
        self.lock = threading.Lock()

    def resolve(self, urlpath):
        path = urllib.parse.unquote(urlpath)
        if "\x00" in path:
            return None
        if path.endswith("/"):
            path += "index.html"
        full = os.path.realpath(os.path.join(self.root, path.lstrip("/")))
        if full != self.root and not full.startswith(self.root + os.sep):
            return None
        return full if os.path.isfile(full) else None

    def get(self, full):
        st = os.stat(full)
        with self.lock:
            ent = self.cache.get(full)
            if ent and ent["mtime"] == st.st_mtime_ns and ent["size"] == st.st_size:
                return ent
        with open(full, "rb") as fh:
            data = fh.read()
        ext = os.path.splitext(full)[1].lower()
        ctype = self.TYPES.get(ext) or mimetypes.guess_type(full)[0] or "application/octet-stream"
        gz = gzip.compress(data, 6) if ctype.startswith(self.COMPRESSIBLE) and len(data) > 1024 else None
        ent = {"mtime": st.st_mtime_ns, "size": st.st_size, "data": data, "gz": gz, "ctype": ctype,
               "etag": '"%s"' % hashlib.sha1(data).hexdigest()[:24]}
        with self.lock:
            self.cache[full] = ent
        return ent


# --------------------------------------------------------------------------
# SSH key store - public keys only, per SSO user
# --------------------------------------------------------------------------
SSH_KEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)(\s+.*)?$"
)


class KeyStore:
    def __init__(self, state_dir):
        self.file = JsonFile(os.path.join(state_dir, "ssh-keys.json"), {})

    @staticmethod
    def fingerprint(pubkey):
        m = SSH_KEY_RE.match(pubkey.strip())
        raw = base64.b64decode(m.group(2) + "==="[: (4 - len(m.group(2)) % 4) % 4])
        return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")

    def list(self, user):
        return list(self.file.load().get(user, []))

    def add(self, user, name, pubkey):
        pubkey = " ".join(pubkey.strip().split())
        m = SSH_KEY_RE.match(pubkey)
        if not m:
            raise ApiError(400, "Ungültiger öffentlicher SSH-Schlüssel")
        try:
            base64.b64decode(m.group(2), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ApiError(400, "Ungültiger öffentlicher SSH-Schlüssel") from exc
        name = name.strip()
        if not re.match(r"^[\w .@+-]{1,64}$", name):
            raise ApiError(400, "Ungültiger Name (1-64 Zeichen: Buchstaben, Ziffern, Leerzeichen, . _ - @ +)")
        with self.file.lock:
            data = self.file.load()
            keys = data.setdefault(user, [])
            if any(k["name"] == name for k in keys):
                raise ApiError(409, "Ein Schlüssel mit diesem Namen existiert bereits")
            entry = {"name": name, "type": m.group(1), "publickey": pubkey, "fingerprint": self.fingerprint(pubkey),
                     "created": now()}
            keys.append(entry)
            self.file.save(data)
            return entry

    def delete(self, user, name):
        with self.file.lock:
            data = self.file.load()
            keys = data.get(user, [])
            new = [k for k in keys if k["name"] != name]
            if len(new) == len(keys):
                return False
            data[user] = new
            self.file.save(data)
            return True

    def drop_user(self, user):
        with self.file.lock:
            data = self.file.load()
            if data.pop(user, None) is not None:
                self.file.save(data)


# --------------------------------------------------------------------------
# WebSocket tunnel
# --------------------------------------------------------------------------
def tunnel(a, b):
    socks = (a, b)
    peer = {a: b, b: a}
    pending = {a: bytearray(), b: bytearray()}
    for s in socks:
        s.setblocking(False)
    want_errors = (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError, InterruptedError)
    try:
        while True:
            want_r = [s for s in socks if len(pending[peer[s]]) < (4 << 20)]
            want_w = [s for s in socks if pending[s]]
            ready = [s for s in want_r if isinstance(s, ssl.SSLSocket) and s.pending()]
            if ready:
                r = ready
                _, w, _ = select.select([], want_w, [], 0)
            else:
                r, w, _ = select.select(want_r, want_w, [], 300)
            for s in r:
                try:
                    data = s.recv(CHUNK)
                except want_errors:
                    continue
                if not data:
                    other = peer[s]
                    if pending[other]:
                        other.settimeout(5)
                        other.sendall(bytes(pending[other]))
                    return
                pending[peer[s]] += data
            for s in socks:
                buf = pending[s]
                if not buf:
                    continue
                try:
                    n = s.send(buf[:16384])
                    del buf[:n]
                except want_errors:
                    pass
    except (OSError, ValueError):
        return


def ident(match):
    """First URL segment of a matched route, decoded."""
    return urllib.parse.unquote(match.group(1))


def as_list(val):
    """List of strings from a JSON list or a comma separated string."""
    items = val if isinstance(val, list) else str(val or "").split(",")
    return [x for x in (str(i).strip() for i in items) if x]


def qs_get(query, key, default=None):
    vals = urllib.parse.parse_qs(query or "", keep_blank_values=True).get(key)
    return vals[0] if vals else default


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "pve-cloud/" + VERSION
    sys_version = ""
    timeout = 120
    disable_nagle_algorithm = True  # header and body are sent separately; otherwise 40 ms pause per answer

    tls = files = limiter = keys = sso = inv = tenants = guard = settings = firewalls = None
    pool = None
    cap_cache = {}
    cap_lock = threading.Lock()
    tenant_admin_lock = threading.Lock()
    maintenance_jobs = set()
    folder_file = None
    ROUTES = ()

    # -- connection setup ---------------------------------------------------
    def setup(self):
        self._ups = {}
        sock = self.request
        sock.settimeout(15)
        try:
            first = sock.recv(1, socket.MSG_PEEK)
        except OSError:
            raise QuietAbort() from None
        if first != b"\x16":
            if first:
                self._plain_redirect(sock)
            raise QuietAbort()
        try:
            self.request = self.tls.context().wrap_socket(sock, server_side=True)
            self._tls_gen = self.tls.generation
        except OSError:
            raise QuietAbort() from None
        super().setup()

    def parse_request(self):
        # After a certificate change, kept-alive connections still speak with the old
        # certificate. Close them without an answer instead of serving: the browser retries on
        # a new connection, sees the new certificate and asks the user, instead of silently
        # failing script requests on new connections.
        if self._tls_gen != self.tls.generation:
            self.close_connection = True
            return False
        return super().parse_request()

    @staticmethod
    def _plain_redirect(sock):
        try:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            lines = data.decode("latin-1", "replace").split("\r\n")
            parts = lines[0].split(" ")
            path = parts[1] if len(parts) >= 2 and re.fullmatch(r"/[\x21-\x7e]*", parts[1]) else "/"
            host = ""
            for line in lines[1:]:
                if line.lower().startswith("host:"):
                    host = line[5:].strip()
                    break
            if re.fullmatch(r"[A-Za-z0-9.\-]+(:\d+)?|\[[0-9A-Fa-f:.]+\](:\d+)?", host):
                resp = ("HTTP/1.1 301 Moved Permanently\r\nLocation: https://%s%s\r\n"
                        "Content-Length: 0\r\nConnection: close\r\n\r\n" % (host, path))
            else:
                resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            sock.sendall(resp.encode("latin-1"))
        except OSError:
            pass

    def finish(self):
        with contextlib.suppress(OSError):
            super().finish()
        for cid in list(self._ups):
            self._close_up(cid)
        with contextlib.suppress(OSError):
            self.connection.close()

    def log_message(self, fmt, *args):
        if CFG.get("debug"):
            log.debug("%s %s", self.client_ip(), fmt % args)

    def log_request(self, code="-", size="-"):
        if CFG.get("debug"):
            log.debug('%s "%s" %s', self.client_ip(), self.requestline, code)

    def client_ip(self):
        ip = self.client_address[0] if self.client_address else "-"
        return ip[7:] if ip.startswith("::ffff:") else ip

    # -- response helpers ----------------------------------------------------
    def security_headers(self, html=False):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "same-origin")
        if CFG.get("hsts"):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; "
                "frame-ancestors 'self'; form-action 'self'; base-uri 'none'; object-src 'none'")

    def send_bytes(self, code, body, ctype, reason=None, extra=(), cache="no-store", html=False):
        self.send_response(code, reason)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for k, v in extra:
            self.send_header(k, v)
        self.security_headers(html)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, reason=None, extra=()):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_bytes(code, body, "application/json;charset=UTF-8", latin1(reason) if reason else None, extra)

    def send_error_json(self, code, message, errors=None):
        code = code if code < 600 else 502
        obj = {"data": None, "message": message + "\n"}
        if errors:
            obj["errors"] = errors
        self.send_json(code, obj, reason=message)

    def send_text(self, code, text):
        self.send_bytes(code, (text + "\n").encode("utf-8"), "text/plain; charset=utf-8")

    def read_body(self, length):
        """The next `length` bytes of the request body in chunks."""
        while length > 0:
            chunk = self.rfile.read(min(CHUNK, length))
            if not chunk:
                raise QuietAbort()
            length -= len(chunk)
            self._unread -= len(chunk)
            yield chunk

    def read_exact(self, length):
        return b"".join(self.read_body(length))

    def request_length(self):
        te = self.headers.get("Transfer-Encoding", "").lower()
        if te and te != "identity":
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        return length if length >= 0 else None

    # -- session ----------------------------------------------------------------
    def cookie_ticket(self):
        m = re.search(r"(?:^|;\s*)%s=([^;]+)" % COOKIE, self.headers.get("Cookie", ""))
        return urllib.parse.unquote(m.group(1)) if m else None

    def session_user(self):
        return self.sso.verify_ticket(self.cookie_ticket())

    def same_origin(self):
        origin = self.headers.get("Origin")
        return not (origin and urllib.parse.urlsplit(origin).netloc != self.headers.get("Host", ""))

    def csrf_ok(self, user):
        return self.same_origin() and self.sso.verify_csrf(user, self.headers.get("CSRFPreventionToken"))

    def session_cookie(self, ticket):
        return ("Set-Cookie", "%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict" % (COOKIE, urllib.parse.quote(ticket, safe="")))

    @staticmethod
    def clear_cookie():
        return ("Set-Cookie", "%s=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0" % COOKIE)

    def priv(self, user, privilege, path="/"):
        return self.sso.has(user, privilege, path)

    def need(self, user, *privileges):
        """One of the privileges on the whole inventory, else 403."""
        if not any(self.priv(user, p) for p in privileges):
            raise ApiError(403, "Keine Berechtigung (%s auf „/“ in der Appliance erforderlich)" % " oder ".join(privileges))

    def need_password(self, user, body, key="password", message="Das Passwort ist falsch"):
        """Confirms a sensitive action with the user's own password."""
        if not self.sso.authenticate(user, str(body.get(key) or "")):
            raise ApiError(403, message, {key: "falsch"})

    def user_call(self, cid, user, method, path, params=None, timeout=60, node=None):
        """API call on a connection with the user's own token (renewed if the host rejects it)."""
        conn = self.inv.connection(cid)

        def call(force):
            return conn.call(method, path, params, token=self.inv.user_token(cid, user, force=force),
                             timeout=timeout, node=node, client_ip=self.client_ip())
        try:
            return call(False)
        except PveError as exc:
            if exc.status != 401:
                raise
            return call(True)

    @classmethod
    def clear_caps(cls, *_args):
        with cls.cap_lock:
            cls.cap_cache.clear()

    def compute_cap(self, user, fresh=False):
        t = time.monotonic()
        with self.cap_lock:
            hit = self.cap_cache.get(user)
            if hit and not fresh and t - hit[1] < 30:
                return hit[0]
        cap = {g: {} for g in list(CAP_GROUPS) + ["access"]}

        def fetch(cid):
            try:
                return self.user_call(cid, user, "GET", "/access/permissions", timeout=20) or {}
            except (PveError, ApiError) as exc:
                log.debug("permissions of %s on %s: %s", user, cid, exc.message)
                return {}

        for perms in self.pool.map(fetch, sorted(self.inv.connections())):
            for path, privs in perms.items():
                for group, rx in CAP_GROUPS.items():
                    if (group == "dc" and path not in ("/", "/sdn")
                            or group == "nodes" and path != "/" and not path.startswith("/nodes")):
                        continue
                    cap[group].update({p: 1 for p, val in (privs or {}).items() if val and rx.match(p)})
        if self.priv(user, "Permissions.Modify"):
            cap["access"] = {"User.Modify": 1, "Group.Allocate": 1, "Permissions.Modify": 1, "Realm.Allocate": 1, "Sys.Audit": 1}
        elif self.tenant_admin_groups(user):
            cap["access"] = {"User.Modify": 1}
        cap["appliance"] = {p: 1 for p in ("Sys.Audit", "Sys.Modify", "Permissions.Modify") if self.priv(user, p)}
        with self.cap_lock:
            if len(self.cap_cache) > 2000:
                self.cap_cache.clear()
            self.cap_cache[user] = (cap, t)
        return cap

    def session_info(self, user, fresh=False):
        u = self.sso.user(user) or {}
        display = " ".join(x for x in (u.get("firstname"), u.get("lastname")) if x) or user
        return {
            "username": user, "display": display, "CSRFPreventionToken": self.sso.csrf_token(user),
            "cap": self.compute_cap(user, fresh=fresh), "tfa": self.sso.tfa_enabled(user),
            "connections": len(self.inv.specs()), "pveuser": sso_mod.pve_user(user),
        }

    def groups_of(self, user):
        return set((self.sso.user(user) or {}).get("groups", []))

    def tenant_admin_groups(self, user):
        groups = self.groups_of(user)
        out = set()
        for tid in self.tenants.all():
            if tenancy.group_id(tid, "admin") in groups:
                out |= {tenancy.group_id(tid, r) for r in tenancy.ROLE_ORDER}
        return out

    def can_manage(self, user, groups):
        if self.priv(user, "Permissions.Modify"):
            return True
        return bool(groups) and set(groups) <= self.tenant_admin_groups(user)

    # -- dispatch ---------------------------------------------------------------
    def do_GET(self):
        length = self.request_length()
        self._unread = length or 0  # body bytes still to be read from the connection
        try:
            self.dispatch()
            # An early answer (401, 403, 404, ...) leaves the body unread; the next request on
            # this connection would start in the middle of it.
            if length is None or self._unread > BUFFER_LIMIT:
                self.close_connection = True
            elif self._unread:
                self.read_exact(self._unread)
        except (QuietAbort, OSError):
            self.close_connection = True

    do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_GET

    def dispatch(self):
        if not self.path.startswith("/"):
            return self.send_error_json(400, "Bad Request")
        path, _, query = self.path.partition("?")
        try:
            if path.startswith("/api2/"):
                return self.gateway(self.path)
            if path.startswith("/cloud/"):
                return self.cloud_api(path, query)
            if self.command not in ("GET", "HEAD"):
                return self.send_error_json(405, "Method Not Allowed")
            if path.startswith(STATIC_PROXY) or path in STATIC_PROXY_FILES:
                return self.static_proxy()
            if path == "/console":
                return self.console(query)
        except (ApiError, PveError) as exc:
            return self.send_error_json(exc.status, exc.message, exc.errors)
        return self.static(path)

    def static(self, path):
        full = self.files.resolve(path)
        if full is None:
            return self.send_text(404, "Not Found")
        ent = self.files.get(full)
        html = ent["ctype"].startswith("text/html")
        inm = self.headers.get("If-None-Match")
        if inm and ent["etag"] in [t.strip() for t in inm.split(",")]:
            self.send_response(304)
            self.send_header("ETag", ent["etag"])
            self.send_header("Cache-Control", "no-cache")
            self.security_headers(html)
            self.end_headers()
            return None
        use_gz = ent["gz"] is not None and "gzip" in self.headers.get("Accept-Encoding", "")
        extra = [("ETag", ent["etag"]), ("Vary", "Accept-Encoding")] + [("Content-Encoding", "gzip")] * use_gz
        return self.send_bytes(200, ent["gz"] if use_gz else ent["data"], ent["ctype"], extra=extra, cache="no-cache", html=html)

    # ===================================================================
    # /cloud/* API
    # ===================================================================
    def json_body(self, limit):
        length = self.request_length()
        if length is None or length > limit:
            raise ApiError(400, "Ungültiger Anfrageinhalt")
        raw = self.read_exact(length) if length else b""
        if not raw:
            return {}
        ctype = self.headers.get("Content-Type", "")
        try:
            if "json" in ctype:
                data = json.loads(raw.decode("utf-8"))
            else:
                data = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode("utf-8"), keep_blank_values=True).items()}
        except ValueError as exc:
            raise ApiError(400, "Ungültiges JSON") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "Ungültiger Anfrageinhalt")
        return data

    def cloud_api(self, path, query):
        """Calls the handler of the route; its result is sent as {data}, None = already answered."""
        method = self.method = "GET" if self.command == "HEAD" else self.command
        known = False
        for want, rx, name, auth in self.ROUTES:
            m = rx.match(path)
            known = known or bool(m)
            if not m or method != want:
                continue
            user = None
            if auth:
                user = self.session_user()
                if not user:
                    return self.send_error_json(401, "Nicht angemeldet")
                if method != "GET" and not self.csrf_ok(user):
                    return self.send_error_json(403, "Ungültiges CSRF-Token – bitte die Seite neu laden")
            elif method != "GET" and (not self.same_origin() or self.headers.get("X-Requested-With") != "pve-cloud"):
                return self.send_error_json(403, "CSRF-Prüfung fehlgeschlagen")
            body = {} if method == "GET" else self.json_body(8 * BUFFER_LIMIT if name == "h_setup_restore" else BUFFER_LIMIT)
            try:
                result = getattr(self, name)(user, m, body, query)
            except ApiError:
                raise
            except PveError as exc:
                # 401/403 of a host must not look like the end of the appliance session
                return self.send_error_json(409 if exc.status in (401, 403) else exc.status, exc.message, exc.errors)
            except ValueError as exc:
                return self.send_error_json(400, str(exc))
            except OSError as exc:
                log.error("%s %s: %s", method, path, exc)
                return self.send_error_json(500, "Speicherfehler der Appliance: %s" % exc)
            except Exception:  # noqa: BLE001 - answer even if the input was malformed in an unexpected way
                log.exception("%s %s failed", method, path)
                return self.send_error_json(500, "Interner Fehler der Appliance")
            return None if result is None else self.send_json(200, {"data": result})
        return self.send_error_json(*((405, "Method Not Allowed") if known else (404, "Not Found")))

    def done(self):
        """Successful answer without content."""
        self.send_json(200, {"data": None})

    # -- public ------------------------------------------------------------------
    @staticmethod
    def brand():
        return Handler.settings.load().get("brand") or CFG["brand"]

    def setup_state(self):
        if self.sso.needs_setup():
            return "code"
        return False if self.settings.setup_completed() else "pending"

    def h_config(self, _user, _m, _body, _q):
        return {"brand": self.brand(), "version": VERSION, "flavors": CFG["flavors"], "hostname": socket.gethostname(),
                "setup": self.setup_state(), "appliance": True, "runtime": appliance_mod.runtime(),
                "realm": sso_mod.REALM, "connected": bool(self.inv.specs())}

    def h_setup_get(self, _user, _m, _body, _q):
        return {"state": self.setup_state(), "runtime": appliance_mod.runtime()}

    def _check_setup_code(self, body):
        if not self.sso.needs_setup():
            raise ApiError(409, "Die Appliance ist bereits eingerichtet")
        ip = self.client_ip()
        if self.limiter.blocked(ip):
            raise ApiError(429, "Zu viele Fehlversuche – bitte später erneut versuchen")
        try:
            with open(CFG["setup_code_file"], "r", encoding="utf-8") as fh:
                code = fh.read().strip()
        except OSError as exc:
            raise ApiError(503, "Kein Einrichtungscode vorhanden – bitte den Container neu starten") from exc
        given = re.sub(r"[\s-]+", "", str(body.get("code") or "")).upper()
        if not code or not hmac.compare_digest(given.encode(), re.sub(r"[\s-]+", "", code).upper().encode()):
            self.limiter.failure(ip)
            log.warning("setup: wrong code from %s", ip)
            raise ApiError(403, "Der Einrichtungscode ist falsch", {"code": "falsch"})
        return ip

    @staticmethod
    def _drop_setup_code():
        with contextlib.suppress(OSError):
            os.unlink(CFG["setup_code_file"])

    def h_setup(self, _user, _m, body, _q):
        """Step 1 of the first-start setup: setup code + first administrator."""
        ip = self._check_setup_code(body)
        name = str(body.get("username") or "admin").strip().lower()
        self.sso.setup(name, str(body.get("password") or ""))
        profile = {k: str(body.get(k) or "").strip() for k in ("firstname", "lastname", "email") if body.get(k)}
        if profile:
            try:
                self.sso.update_user(name, profile)
            except ApiError as exc:
                log.warning("setup: profile of %s not saved: %s", name, exc.message)
        self._drop_setup_code()
        self.inv.sync_all()  # mirror the first administrator before the first API call
        log.info("appliance set up by %s, first administrator %s", ip, name)
        return self._login_ok(name)

    def h_setup_restore(self, _user, _m, body, _q):
        """Alternative step 1: restore the configuration of another appliance from a backup."""
        self._check_setup_code(body)
        try:
            blob = base64.b64decode(str(body.get("data") or ""), validate=True)
        except ValueError as exc:
            raise ApiError(400, "Die Sicherungsdatei ist beschädigt", {"file": "beschädigt"}) from exc
        info, files = appliance_mod.read_backup(blob, str(body.get("passphrase") or ""))
        self.inv.stop()
        appliance_mod.restore_backup(CFG["state_dir"], files)
        settings = appliance_mod.Settings(CFG["state_dir"])
        if not settings.setup_completed():
            settings.complete_setup("restore")
        self._drop_setup_code()
        log.warning("configuration restored from a backup of %s (%s, version %s) – restarting",
                    info.get("hostname"), time.strftime("%Y-%m-%d %H:%M", time.localtime(info.get("created") or 0)),
                    info.get("version"))
        threading.Timer(1.0, restart_process).start()
        return {"restored": sorted(files), "hostname": info.get("hostname"), "created": info.get("created"),
                "version": info.get("version"), "restart": True}

    def h_setup_complete(self, user, _m, body, _q):
        """Last step of the first-start setup: settings, certificate, done (never shown again)."""
        self.need(user, "Sys.Modify")
        if self.setup_state() != "pending":
            raise ApiError(409, "Die Einrichtung ist bereits abgeschlossen")
        self._apply_settings(body)
        cert = body.get("certificate") if isinstance(body.get("certificate"), dict) else None
        if cert:
            self._apply_certificate(cert)
        self.settings.complete_setup(user)
        log.info("first-start setup completed by %s", user)
        return {"completed": True, "certificate_changed": bool(cert)}

    def _login_ok(self, name):
        ticket, _csrf = self.sso.issue_ticket(name)
        self.sso.record_login(name)
        self.limiter.success(self.client_ip())
        self.send_json(200, {"data": self.session_info(name, fresh=True)}, extra=[self.session_cookie(ticket)])

    def h_login(self, _user, _m, body, _q):
        ip = self.client_ip()
        if self.limiter.blocked(ip):
            log.warning("login blocked by rate limit; rhost=%s", ip)
            raise ApiError(429, "Zu viele fehlgeschlagene Anmeldeversuche – bitte später erneut versuchen")
        if body.get("tfa_ticket"):
            name = self.sso.verify_tfa_ticket(body.get("tfa_ticket"))
            if not name:
                raise ApiError(401, "Die Anmeldung ist abgelaufen – bitte erneut anmelden")
            if not self.sso.check_second_factor(name, body.get("otp")):
                self.limiter.failure(ip)
                log.warning("tfa failure; rhost=%s user=%s", ip, latin1(name, 80))
                raise ApiError(401, "Der Code ist falsch")
            log.info("login %s from %s (TOTP)", name, ip)
            return self._login_ok(name)
        name = self.sso.authenticate(body.get("username"), str(body.get("password") or ""))
        if not name:
            self.limiter.failure(ip)
            log.warning("authentication failure; rhost=%s user=%s", ip, latin1(body.get("username"), 80))
            raise ApiError(401, "Benutzername oder Passwort falsch")
        if self.sso.tfa_enabled(name):
            return {"tfa": True, "tfa_ticket": self.sso.tfa_ticket(name)}
        log.info("login %s from %s", name, ip)
        return self._login_ok(name)

    def h_logout(self, _user, _m, _body, _q):
        self.send_json(200, {"data": None}, extra=[self.clear_cookie()])

    def h_session(self, _user, _m, _body, _q):
        user = self.session_user()
        if not user:
            raise ApiError(401, "Nicht angemeldet")
        return self.session_info(user)

    def h_renew(self, user, _m, _body, _q):
        ticket, _csrf = self.sso.issue_ticket(user)
        self.send_json(200, {"data": self.session_info(user)}, extra=[self.session_cookie(ticket)])

    # -- account -----------------------------------------------------------------
    def h_account(self, user, _m, _body, _q):
        u = self.sso.user(user)
        out = self.sso.public_user(user, u)
        out["recovery_left"] = self.sso.recovery_left(user)
        out["pveuser"] = sso_mod.pve_user(user)
        return out

    def h_account_put(self, user, _m, body, _q):
        fields = {k: body.get(k) for k in ("firstname", "lastname", "email") if k in body}
        return self.sso.update_user(user, fields)

    def h_account_password(self, user, _m, body, _q):
        self.need_password(user, body, "current", "Das aktuelle Passwort ist falsch")
        self.sso.set_password(user, str(body.get("password") or ""))
        log.info("password of %s changed", user)
        return self.h_renew(user, None, None, None)

    def h_totp_begin(self, user, _m, body, _q):
        self.need_password(user, body)
        return self.sso.totp_begin(user)

    def h_totp_enable(self, user, _m, body, _q):
        codes = self.sso.totp_enable(user, body.get("code"))
        log.info("TOTP enabled for %s", user)
        return {"recovery": codes}

    def h_totp_disable(self, user, _m, body, _q):
        self.need_password(user, body)
        self.sso.totp_disable(user)
        log.info("TOTP disabled for %s", user)
        self.done()

    # -- SSH keys -------------------------------------------------------------------
    def h_keys(self, user, _m, _body, _q):
        return self.keys.list(user)

    def h_keys_add(self, user, _m, body, _q):
        return self.keys.add(user, str(body.get("name", "")), str(body.get("publickey", "")))

    def h_keys_del(self, user, m, _body, _q):
        if not self.keys.delete(user, ident(m)):
            raise ApiError(404, "Schlüssel nicht gefunden")
        self.done()

    # -- SSO directory --------------------------------------------------------------
    def h_sso_users(self, user, _m, _body, _q):
        users = self.sso.list_users()
        if self.priv(user, "Permissions.Modify"):
            return users
        allowed = self.tenant_admin_groups(user)
        if not allowed:
            raise ApiError(403, "Keine Berechtigung")
        return [u for u in users if u["groups"] and set(u["groups"]) <= allowed]

    def h_sso_user_create(self, user, _m, body, _q):
        groups = as_list(body.get("groups"))
        if not self.can_manage(user, groups):
            raise ApiError(403, "Sie dürfen Benutzer nur in den Gruppen Ihres Mandanten anlegen")
        password = body.get("password")
        res = self.sso.create_user(body.get("userid"), dict(body, groups=groups), password=str(password) if password else None)
        log.info("user %s created by %s", res["userid"], user)
        return res

    def _target_user(self, user, m, new_groups=None):
        """Name of the user in the URL if `user` may manage them, else 403."""
        name = ident(m)
        data = self.sso.data()
        target = data["users"].get(name)
        if not target:
            raise ApiError(404, "Benutzer „%s“ nicht gefunden" % name)
        if not self.priv(user, "Permissions.Modify") and (
                not self.can_manage(user, target.get("groups"))
                or new_groups is not None and not self.can_manage(user, new_groups)
                # own permissions go beyond the tenant: taking over such an account would too
                or any(e["ugid"] == "user:" + name for e in data["acl"])):
            raise ApiError(403, "Keine Berechtigung für diesen Benutzer")
        return name

    def h_sso_user_update(self, user, m, body, _q):
        groups = None if body.get("groups") is None else as_list(body["groups"])
        name = self._target_user(user, m, groups)
        if name == user and body.get("enable") is not None and not truthy(body["enable"]):
            raise ApiError(400, "Sie können sich nicht selbst sperren")
        return self.sso.update_user(name, dict(body, groups=groups))

    def h_sso_user_delete(self, user, m, _body, _q):
        name = self._target_user(user, m)
        if name == user:
            raise ApiError(400, "Sie können sich nicht selbst löschen")
        self.sso.delete_user(name)
        self.keys.drop_user(name)
        log.info("user %s deleted by %s", name, user)
        self.done()

    def h_sso_user_password(self, user, m, body, _q):
        name = self._target_user(user, m)
        self.sso.set_password(name, str(body.get("password") or ""))
        log.info("password of %s set by %s", name, user)
        self.done()

    def h_sso_user_totp(self, user, m, _body, _q):
        name = self._target_user(user, m)
        self.sso.totp_disable(name)
        log.info("TOTP of %s reset by %s", name, user)
        self.done()

    def h_sso_groups(self, user, _m, _body, _q):
        groups = self.sso.list_groups()
        if self.priv(user, "Permissions.Modify"):
            return groups
        allowed = self.tenant_admin_groups(user)
        if not allowed:
            raise ApiError(403, "Keine Berechtigung")
        return [g for g in groups if g["groupid"] in allowed]

    def h_sso_group_create(self, user, _m, body, _q):
        self.need(user, "Permissions.Modify")
        self.sso.create_group(str(body.get("groupid") or ""), body.get("comment", ""))
        self.done()

    def h_sso_group_update(self, user, m, body, _q):
        self.need(user, "Permissions.Modify")
        members = body.get("members")
        self.sso.update_group(ident(m), body.get("comment"), None if members is None else as_list(members))
        self.done()

    def h_sso_group_delete(self, user, m, _body, _q):
        self.need(user, "Permissions.Modify")
        gid = ident(m)
        g = self.sso.data()["groups"].get(gid) or {}
        if g.get("tenant") and g["tenant"] in self.tenants.all():
            raise ApiError(409, "Die Gruppe gehört zum Mandanten „%s“ und wird mit ihm gelöscht" % g["tenant"])
        self.sso.delete_group(gid)
        self.done()

    def h_sso_roles(self, _user, _m, _body, _q):
        return self.sso.list_roles()

    def h_sso_privs(self, _user, _m, _body, _q):
        return sso_mod.ALL_PRIVS

    def h_sso_role_create(self, user, _m, body, _q):
        self.need(user, "Permissions.Modify")
        self.sso.save_role(str(body.get("roleid") or ""), body.get("privs") or [], body.get("comment", ""), create=True)
        self.done()

    def h_sso_role_update(self, user, m, body, _q):
        self.need(user, "Permissions.Modify")
        self.sso.save_role(ident(m), body.get("privs") or [], body.get("comment", ""))
        self.done()

    def h_sso_role_delete(self, user, m, _body, _q):
        self.need(user, "Permissions.Modify")
        self.sso.delete_role(ident(m))
        self.done()

    def h_sso_acl(self, user, _m, _body, _q):
        self.need(user, "Permissions.Modify")
        return self.sso.list_acl()

    def h_sso_acl_put(self, user, _m, body, _q):
        self.need(user, "Permissions.Modify")
        ugids = ["user:" + u for u in as_list(body.get("users"))] + ["group:" + g for g in as_list(body.get("groups"))]
        if not ugids:
            raise ApiError(400, "Benutzer oder Gruppe angeben")
        for role in as_list(body.get("roles")):
            self.sso.set_acl(str(body.get("path") or ""), ugids, role, propagate=truthy(body.get("propagate", 1)),
                             delete=truthy(body.get("delete")))
        log.info("permissions on %s changed by %s", body.get("path"), user)
        self.done()

    def h_sso_objects(self, user, _m, _body, _q):
        """Inventory objects for the permission editor."""
        self.need(user, "Permissions.Modify")
        out = [{"path": "/", "type": "root", "label": "Rechenzentrum (alle Verbindungen)"}]
        for p in sorted(set(self.tenants.all()) | {r["pool"] for r in self.inv.resources("pool") if r.get("pool")}):
            out.append({"path": "/pool/" + p, "type": "pool", "label": "Pool / Mandant %s (alle Verbindungen)" % p})
        resources = sorted(self.inv.resources(), key=lambda x: (x.get("type", ""), str(x.get("id"))))
        for cid, conn in sorted(self.inv.connections().items()):
            found = {"/c/" + cid: ("connection", conn.name)}
            for r in resources:
                t = r.get("type")
                if r["connection"] != cid:
                    continue
                if inventory_mod.is_guest(r):
                    found["/c/%s/vms/%s" % (cid, r["vmid"])] = (t, "%s (%s)" % (r.get("name") or r["vmid"], r["vmid"]))
                elif t in ("node", "storage", "pool") and r.get(t):  # shared storages appear once per node
                    found["/c/%s/%s/%s" % (cid, "nodes" if t == "node" else t, r[t])] = (t, r[t])
            out += [{"path": path, "type": t, "label": label, "connection": cid} for path, (t, label) in found.items()]
        return out

    # -- connections ------------------------------------------------------------------
    def h_conns(self, user, _m, _body, _q):
        status = self.inv.status()
        if not (self.priv(user, "Sys.Audit") or self.priv(user, "Sys.Modify")):
            return [{k: c[k] for k in ("id", "name", "kind", "nodes", "ok")} for c in status]
        return status

    # -- Proxmox Backup Server ----------------------------------------------------------
    def _pbs_entry(self, m):
        entry = self.inv.secrets.load().get("pbs", {}).get(m.group(1))
        if not entry:
            raise ApiError(404, "Backup Server nicht gefunden")
        return entry

    @staticmethod
    def _pbs_call(entry, method, path, params=None, timeout=30):
        return pve.request(entry["host"], entry["port"], entry["fingerprint"], method, path, params,
                           auth="PBSAPIToken=%s:%s" % (entry["token"], entry["secret"]), timeout=timeout)

    def _pbs_stores(self, entry):
        rows = self._pbs_call(entry, "GET", "/admin/datastore", timeout=12)
        if not isinstance(rows, list) or any(not isinstance(r, dict) or not isinstance(r.get("store"), str) for r in rows):
            raise ApiError(502, "Keine gültige Datastore-Liste vom Backup Server erhalten")
        return sorted(r["store"] for r in rows)

    def h_pbs(self, user, _m, _body, _q):
        self.need(user, "Sys.Audit", "Sys.Modify")
        return [dict({k: row[k] for k in ("name", "host", "port", "stores", "checked")}, id=key)
                for key, row in self.inv.secrets.load().get("pbs", {}).items()]

    def h_pbs_add(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        host = str(body.get("host") or "").strip().lower()
        port = int(body.get("port") or 8007)
        name = str(body.get("name") or "").strip() or host
        token = str(body.get("token") or "").strip()
        secret = str(body.get("secret") or "").strip()
        if not re.fullmatch(r"[a-z0-9.-]{1,253}|[0-9a-f:]{2,39}", host) or not 1 <= port <= 65535 or len(name) > 80:
            raise ApiError(400, "Ungültige Adresse, Port oder Anzeigename")
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+", token) or not re.fullmatch(r"[!-~]{1,512}", secret):
            raise ApiError(400, "Bitte eine vollständige PBS-Token-ID und das zugehörige Secret eingeben")
        entry = {"name": name, "host": host, "port": port, "token": token, "secret": secret,
                 "fingerprint": pve.normalize_fingerprint(body.get("fingerprint")), "checked": now()}
        entry["stores"] = self._pbs_stores(entry)
        vault = self.inv.secrets
        with vault.lock:
            data = vault.load()
            servers = data.setdefault("pbs", {})
            if any((v["host"], v["port"]) == (host, port) for v in servers.values()):
                raise ApiError(409, "Dieser Backup Server ist bereits eingetragen")
            servers[secrets.token_hex(12)] = entry
            vault.save(data)
        return {"added": True}

    def h_pbs_delete(self, user, m, _body, _q):
        self.need(user, "Sys.Modify")
        self._pbs_entry(m)
        vault = self.inv.secrets
        with vault.lock:
            data = vault.load()
            data["pbs"].pop(m.group(1), None)
            vault.save(data)
        return {"removed": True}

    def h_pbs_refresh(self, user, m, body, _q):
        """Reads the datastores again; "attach" also adds one as a storage of a connection."""
        self.need(user, "Sys.Modify")
        entry = self._pbs_entry(m)
        stores = self._pbs_stores(entry)
        vault = self.inv.secrets
        with vault.lock:
            data = vault.load()
            if m.group(1) not in data["pbs"]:
                raise ApiError(404, "Backup Server wurde entfernt")
            data["pbs"][m.group(1)].update(stores=stores, checked=now())
            vault.save(data)
        if m.group(2) == "attach":
            cid, store = str(body.get("connection") or ""), body.get("datastore")
            storage = str(body.get("storage") or "").strip()
            if cid not in self.inv.specs() or store not in stores or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", storage):
                raise ApiError(400, "Verbindung, Datastore und Speicher-ID prüfen")
            self.user_call(cid, user, "POST", "/storage", {
                "type": "pbs", "content": "backup", "storage": storage, "datastore": store,
                "server": entry["host"], "port": entry["port"], "fingerprint": entry["fingerprint"],
                "username": entry["token"], "password": entry["secret"],
                "namespace": str(body.get("namespace") or "").strip() or None})
        return {"stores": stores}

    def h_pbs_admin(self, user, m, body, query):
        # The stored token can see backups outside a tenant's PVE scope.
        self.need(user, "Sys.Modify")
        entry, action = self._pbs_entry(m), m.group(2)
        if action == "tasks":
            fields = ("worker-type", "worker-id", "starttime", "endtime", "status")
            rows = self._pbs_call(entry, "GET", "/nodes/localhost/tasks", {"limit": 25})
            return [{k: row.get(k) for k in fields} for row in rows or []]

        def arg(key):
            return body.get(key) if self.method == "POST" else qs_get(query, key)

        store = arg("store")
        if store not in entry["stores"] or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", store):
            raise ApiError(400, "Unbekannter Datastore. Bitte die Verbindung aktualisieren.")
        path = "/admin/datastore/%s/%s" % (store, action)
        params = {"ns": arg("ns") or None}
        if action == "status":
            return self._pbs_call(entry, "GET", path)
        if action == "snapshots":
            fields = ("backup-type", "backup-id", "backup-time", "size", "comment", "protected", "verification")
            return [{k: row.get(k) for k in fields} for row in self._pbs_call(entry, "GET", path, params) or []]
        if action == "gc":
            params = {}
        else:  # verify
            params["ignore-verified"] = 0
            if "snapshot" in body:
                snap, fields = body["snapshot"], ("backup-type", "backup-id", "backup-time")
                if not isinstance(snap, dict) or not all(snap.get(k) for k in fields):
                    raise ApiError(400, "Unvollständige Snapshot-Angabe")
                params.update({k: snap[k] for k in fields})
        return {"upid": self._pbs_call(entry, "POST", path, params)}

    def h_pfsense(self, user, m, body, _q):
        """The registered firewalls; without an id: list or add."""
        self.need(user, *(("Sys.Audit", "Sys.Modify") if self.method == "GET" else ("Sys.Modify",)))
        fid = m.group(1)
        if self.method == "GET":
            return self.firewalls.list()
        if self.method == "DELETE":
            return self.firewalls.remove(fid, user) or {"removed": True}
        return self.firewalls.save(fid, body, user)

    def h_pfsense_objects(self, user, m, body, _q):
        self.need(user, *(("Sys.Audit", "Sys.Modify") if self.method == "GET" else ("Sys.Modify",)))
        fid, name = m.groups()
        if self.method == "GET":
            return getattr(self.firewalls, name)(fid) if name in ("overview", "pending") else self.firewalls.rows(fid, name)
        if self.method == "POST" and name == "apply":
            return self.firewalls.apply(fid, body.get("groups"), user)
        if self.method == "POST" and name == "services":
            return self.firewalls.service(fid, body, user)
        action = {"POST": "create", "DELETE": "delete", "PUT": "move" if "move" in body else "update"}[self.method]
        return self.firewalls.write(fid, name, action, body, user)

    def h_conn_probe(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        return self.inv.probe(body.get("host"), body.get("port") or pve.DEFAULT_PORT)

    def h_conn_add(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        auth = body.get("auth") if isinstance(body.get("auth"), dict) else {}
        res = self.inv.add(body.get("host"), body.get("port"), body.get("fingerprint"), auth, user, body.get("name"))
        self.clear_caps()
        return res

    def h_conn_update(self, user, m, body, _q):
        self.need(user, "Sys.Modify")
        self.inv.rename(m.group(1), body.get("name"))
        self.done()

    def h_conn_delete(self, user, m, _body, query):
        self.need(user, "Sys.Modify")
        out = self.inv.remove(m.group(1), cleanup=qs_get(query, "cleanup", "1") == "1")
        self.clear_caps()
        return {"log": out}

    def h_conn_sync(self, user, m, _body, _q):
        self.need(user, "Sys.Modify")
        self.inv.connection(m.group(1))
        self.inv.refresh(m.group(1))
        state = self.inv.sync_connection(m.group(1))
        self.clear_caps()
        return state or {}

    # -- placement / migration ------------------------------------------------------
    def allowed_connections(self, user):
        """Connections the user may place guests on (tenant scope), None = all."""
        if self.priv(user, "Permissions.Modify"):
            return None
        groups = self.groups_of(user)
        scopes = [set(spec.get("connections") or []) for tid, spec in self.tenants.all().items()
                  if any(tenancy.group_id(tid, r) in groups for r in tenancy.ROLE_ORDER)]
        return set().union(*scopes) if scopes and all(scopes) else None

    def h_placement(self, user, _m, _body, query):
        def num(key, default):
            try:
                return max(0, int(float(qs_get(query, key, default))))
            except (TypeError, ValueError):
                return default
        allowed = self.allowed_connections(user)
        excluded = self.settings.load()["maintenance"]
        nodes = {r["node"] for r in self.inv.resources("node")
                 if r["node"] not in excluded and (allowed is None or r["connection"] in allowed)}
        return self.inv.placement(
            qs_get(query, "type", "qemu"), num("cores", 1), num("memory", 1024), num("disk", 0),
            qs_get(query, "storage") or None, nodes)

    def h_migrate(self, user, _m, body, _q):
        node, target = str(body.get("node") or ""), str(body.get("target") or "")
        gtype = str(body.get("type") or "")
        try:
            vmid = int(body.get("vmid"))
        except (TypeError, ValueError) as exc:
            raise ApiError(400, "VMID fehlt") from exc
        if gtype not in ("qemu", "lxc") or not node or not target or node == target:
            raise ApiError(400, "Quelle und Ziel angeben")
        src, dst = self.inv.node_owner(node), self.inv.node_owner(target)
        if not src or not dst:
            raise ApiError(404, "Host nicht im Inventar")
        if target in self.settings.load()["maintenance"]:
            raise ApiError(409, "Der Zielhost befindet sich im Wartungsmodus")
        guest = next((g for g in self.inv.guests() if g["connection"] == src and int(g["vmid"]) == vmid), {})
        online = truthy(body.get("online", 1)) and guest.get("status") == "running"
        base = "/nodes/%s/%s/%d" % (q(node), gtype, vmid)
        params = {("online" if gtype == "qemu" else "restart"): 1} if online else {}
        target_storage = str(body.get("target_storage") or "").strip()
        if src == dst:
            params["target"] = target
            if gtype == "qemu" and truthy(body.get("with_local_disks", 1)):
                params["with-local-disks"] = 1
            if target_storage:  # the two APIs spell this parameter differently
                params["targetstorage" if gtype == "qemu" else "target-storage"] = target_storage
            return {"upid": self.user_call(src, user, "POST", base + "/migrate", params), "kind": "cluster"}
        # between connections: remote migration
        if not target_storage:
            raise ApiError(400, "Für eine Migration zwischen Verbindungen muss ein Ziel-Speicher ausgewählt werden")
        pool = guest.get("pool")
        tid = self.guard.snapshot().tenant_of_pool(pool)
        scope = self.tenants.get(tid).get("connections") if tid else None
        if scope and dst not in scope:
            raise ApiError(403, "Der Mandant darf auf dieser Verbindung keine Instanzen betreiben")
        check_path = ("/pool/" + pool) if pool else "/vms/%d" % vmid
        perms = self.user_call(dst, user, "GET", "/access/permissions", {"path": check_path}) or {}
        if not (perms.get(check_path) or {}).get("VM.Allocate"):
            raise ApiError(403, "Sie dürfen auf „%s“ keine Instanzen anlegen (VM.Allocate auf %s)"
                           % (self.inv.connection(dst).name, check_path))
        if dst in self.inv.vmid_owners(vmid):
            raise ApiError(409, "Die ID %d ist auf dem Ziel bereits vergeben" % vmid)
        dconn = self.inv.connection(dst)
        ep = dconn.ordered_endpoints(target)[0]
        if not dconn.service_token or not ep.fingerprint:
            raise ApiError(503, "Ziel ohne Dienstkonto oder Fingerabdruck")
        endpoint = "apitoken=PVEAPIToken=%s=%s,host=%s,port=%d,fingerprint=%s" % (
            dconn.service_token[0], dconn.service_token[1], ep.host, ep.port, ep.fingerprint)
        params.update({"target-endpoint": endpoint, "target-vmid": vmid, "delete": 1, "target-storage": target_storage,
                       "target-bridge": str(body.get("target_bridge") or "1")})
        upid = self.user_call(src, user, "POST", base + "/remote_migrate", params)
        log.info("remote migration of %d from %s to %s (%s) by %s", vmid, src, dst, ep.node, user)
        threading.Thread(target=self._after_remote_migration,
                         args=(src, node, upid, dst, pool, vmid, gtype), daemon=True).start()
        return {"upid": upid, "kind": "remote", "target_node": ep.node}

    def _wait_task(self, cid, node, upid, hours=4):
        """Exit status of a task on a host, None if it does not end in time."""
        path = "/nodes/%s/tasks/%s/status" % (q(node), q(upid))
        deadline = time.monotonic() + hours * 3600
        while time.monotonic() < deadline:
            with contextlib.suppress(PveError, ApiError):  # the host may be unreachable for a while
                status = self.inv.connection(cid).call("GET", path, node=node, timeout=15) or {}
                if status.get("status") == "stopped":
                    return str(status.get("exitstatus") or "")
            time.sleep(TASK_POLL)
        return None

    def _maintenance_record(self, node):
        """State of a host; a drain that a restart interrupted is reported as an error."""
        with self.settings.file.lock:
            data = self.settings.load()
            record = data["maintenance"].get(node)
            if record and record.get("state") == "draining" and record.get("job") not in self.maintenance_jobs:
                record.update(state="error", error="Wartungsmigration wurde durch einen Neustart unterbrochen")
                self.settings.file.save(data)
            return record

    def h_maintenance(self, user, m, body, _q):
        node = ident(m)
        cid = self.inv.node_owner(node)
        if not cid:
            raise ApiError(404, "Host nicht im Inventar")
        path = "/c/%s/nodes/%s" % (cid, node)
        may_write = self.priv(user, "Sys.Modify", path)
        if self.method == "GET":
            if not may_write and not self.priv(user, "Sys.Audit", path):
                raise ApiError(403, "Keine Berechtigung")
            return self._maintenance_record(node) or {"state": "normal"}
        if not may_write:
            raise ApiError(403, "Keine Berechtigung (Sys.Modify auf Host „%s“ erforderlich)" % node)
        if self.method == "DELETE":
            with self.settings.file.lock:
                if (self._maintenance_record(node) or {}).get("state") == "draining":
                    raise ApiError(409, "Die Migrationen laufen noch")
                data = self.settings.load()
                data["maintenance"].pop(node, None)
                self.settings.file.save(data)
            log.info("host %s left maintenance mode by %s", node, user)
            return {"state": "normal"}
        target = str(body.get("target") or "").strip()
        if not target or target == node:
            raise ApiError(400, "Einen anderen Zielhost auswählen")
        dst = self.inv.node_owner(target)
        if not dst:
            raise ApiError(404, "Zielhost nicht im Inventar")
        online = {r["node"] for r in self.inv.resources("node") if r.get("status") == "online"}
        if node not in online:
            raise ApiError(409, "Der Quellhost ist nicht online und kann nicht drainiert werden")
        if target not in online:
            raise ApiError(409, "Der Zielhost ist nicht online")
        options = {k: str(body.get(k) or "").strip() or None for k in ("target_storage", "target_bridge")}
        if cid != dst and not options["target_storage"]:
            raise ApiError(400, "Für eine Migration zwischen Verbindungen muss ein Ziel-Speicher ausgewählt werden")
        with self.settings.file.lock:
            data = self.settings.load()
            if target in data["maintenance"]:
                raise ApiError(409, "Der Zielhost befindet sich im Wartungsmodus")
            if node in data["maintenance"]:
                raise ApiError(409, "Für diesen Host läuft bereits eine Wartungsmigration")
            guests = [g for g in self.inv.guests() if g.get("node") == node]
            job = secrets.token_hex(12)
            record = data["maintenance"][node] = {
                "state": "draining", "job": job, "target": target,
                "completed": 0, "total": len(guests), "errors": [], "started": now()}
            self.maintenance_jobs.add(job)
            self.settings.file.save(data)
        threading.Thread(target=self._maintenance_worker, args=(node, dict(options, target=target), user, job, guests),
                         name="maintenance-" + node, daemon=True).start()
        log.info("host %s entered maintenance drain toward %s by %s", node, target, user)
        return record

    def _maintenance_worker(self, node, options, user, job, guests):
        """Migrates the guests of a host one after the other and records the progress."""
        errors, done = [], 0

        def save(**updates):
            with self.settings.file.lock:
                data = self.settings.load()
                item = data["maintenance"].get(node)
                if item and item.get("job") == job:
                    item.update(updates, completed=done, errors=errors)
                    self.settings.file.save(data)
        try:
            for guest in guests:
                try:
                    result = self.h_migrate(user, None, dict(options, node=node, type=guest["type"], vmid=guest["vmid"]), None)
                    status = self._wait_task(guest["connection"], node, result["upid"])
                    if status is None:
                        error = "Zeitüberschreitung beim Warten auf Migration"
                    else:
                        error = None if status.startswith(TASK_OK) else status or "Migration fehlgeschlagen"
                except (ApiError, PveError, OSError) as exc:
                    error = getattr(exc, "message", str(exc))
                if error:
                    errors.append({"vmid": guest["vmid"], "name": guest.get("name"), "message": error})
                else:
                    done += 1
                save()
            save(state="error" if errors else "maintenance", finished=now())
        except Exception as exc:  # noqa: BLE001
            log.exception("maintenance drain of %s failed", node)
            errors.append({"message": str(exc)})
            save(state="error", finished=now())
        finally:
            self.maintenance_jobs.discard(job)

    def h_instance_folders(self, user, _m, body, _q):
        store = self.folder_file
        with store.lock:
            data = store.load()
            if self.method == "GET":
                return data["users"].get(user) or {"folders": [], "assignments": {}}
            folders, assignments = body.get("folders"), body.get("assignments")
            if not isinstance(folders, list) or not isinstance(assignments, dict):
                raise ApiError(400, "Ordner und Zuordnungen fehlen")
            valid = {str(path).strip() for path in folders}
            if len(valid) > 200 or len(assignments) > 5000:
                raise ApiError(400, "Zu viele Ordner oder Instanzen")
            for path in valid:
                parts = path.split("/")
                if len(parts) > 8 or not all(re.fullmatch(r"[\w .()-]{1,64}", p) for p in parts):
                    raise ApiError(400, "Ungültiger Ordnername")
                if len(parts) > 1 and "/".join(parts[:-1]) not in valid:
                    raise ApiError(400, "Übergeordneter Ordner „%s“ fehlt" % "/".join(parts[:-1]))
            assignments = {guest: path for guest, path in assignments.items() if path}
            if not all(re.fullmatch(r"[\w.-]{1,80}:(qemu|lxc)/\d+", guest) for guest in assignments):
                raise ApiError(400, "Ungültige Instanzzuordnung")
            if not all(isinstance(path, str) and path in valid for path in assignments.values()):
                raise ApiError(400, "Der zugewiesene Ordner existiert nicht")
            data["users"][user] = {"folders": sorted(valid, key=str.casefold), "assignments": assignments}
            store.save(data)
            return data["users"][user]

    def _after_remote_migration(self, src, node, upid, dst, pool, vmid, gtype):
        """Restores guest pool and folder placement after remote_migrate completes."""
        if not (self._wait_task(src, node, upid) or "").startswith(TASK_OK):
            return
        if pool:
            try:
                call = self.inv.connection(dst).call
                if pool not in {p.get("poolid") for p in call("GET", "/pools") or []}:
                    call("POST", "/pools", {"poolid": pool})
                call("PUT", "/pools", {"poolid": pool, "vms": vmid, "allow-move": 1})
                log.info("migrated guest %d added to pool %s on %s", vmid, pool, dst)
            except (PveError, ApiError) as exc:
                log.error("pool assignment after migration of %d failed: %s", vmid, exc.message)
        old_key, new_key = ("%s:%s/%d" % (cid, gtype, vmid) for cid in (src, dst))
        try:
            with self.folder_file.lock:
                data = self.folder_file.load()
                moved = [p["assignments"] for p in data["users"].values() if old_key in p["assignments"]]
                for assignments in moved:
                    assignments[new_key] = assignments.pop(old_key)
                if moved:
                    self.folder_file.save(data)
        except (OSError, ValueError) as exc:
            log.error("folder assignment after migration of %d failed: %s", vmid, exc)

    # -- appliance ----------------------------------------------------------------------
    STARTED = time.time()

    def h_appliance(self, user, _m, _body, _q):
        self.need(user, "Sys.Audit", "Sys.Modify")
        st = self.settings.load()
        return {
            "version": VERSION, "runtime": appliance_mod.runtime(), "hostname": socket.gethostname(),
            "uptime": int(time.time() - self.STARTED), "state_dir": CFG["state_dir"],
            "brand": self.brand(), "names": st["names"], "setup": st["setup"],
            "certificate": self.tls.info(), "ports": {"https": CFG["port"], "http": CFG["http_port"]},
            "connections": len(self.inv.specs()), "users": len(self.sso.data()["users"]),
            "python": sys.version.split()[0],
        }

    def h_network_labels(self, user, _m, body, _q):
        if self.method == "GET":
            self.need(user, "Sys.Audit", "Sys.Modify")
            return self.settings.load().get("network_labels") or {}
        self.need(user, "Sys.Modify")
        labels = body.get("labels") or {}
        if not isinstance(labels, dict):
            raise ApiError(400, "Netzwerknamen müssen hostweise angegeben werden")
        clean = {}
        for node, entries in labels.items():
            if not isinstance(node, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", node) or not isinstance(entries, dict):
                raise ApiError(400, "Ungültige Hostzuordnung")
            clean[node] = {}
            for iface, name in entries.items():
                name = re.sub(r"\s+", " ", str(name or "")).strip()
                if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", iface) or len(name) > 80:
                    raise ApiError(400, "Ungültiger Interface-Name oder Netzwerkname")
                if name:
                    clean[node][iface] = name
        self.settings.update(network_labels=clean)
        return clean

    def _apply_settings(self, body):
        if "brand" in body:
            brand = re.sub(r"\s+", " ", str(body.get("brand") or "")).strip()
            if len(brand) > 40:
                raise ApiError(400, "Der Name darf höchstens 40 Zeichen haben", {"brand": "höchstens 40 Zeichen"})
            self.settings.update(brand=brand)
            self.sso.issuer = self.brand()

    def _apply_certificate(self, cert):
        mode = cert.get("mode")
        if mode == "self-signed":
            names = appliance_mod.parse_names(cert.get("names"))
            appliance_mod.self_signed(CFG["cert"], CFG["key"], names, self.brand())
            self.settings.update(names=names)
        elif mode == "custom":
            appliance_mod.custom_certificate(CFG["cert"], CFG["key"], cert.get("cert"), cert.get("key"))
        else:
            raise ApiError(400, "Unbekannte Zertifikatsart", {"mode": "self-signed oder custom"})
        threading.Timer(1.0, self.tls.reload).start()  # answer over the current connection first

    def h_appliance_settings(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        self._apply_settings(body)
        return {"brand": self.brand()}

    def h_appliance_certificate(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        self._apply_certificate(body)
        return {"changed": True}

    def h_appliance_export(self, user, _m, body, _q):
        self.need(user, "Sys.Modify")
        self.need_password(user, body, message="Ihr Kennwort ist falsch")
        blob = appliance_mod.export_backup(CFG["state_dir"], str(body.get("passphrase") or ""), VERSION)
        log.info("configuration backup exported by %s", user)
        name = "pve-cloud-%s-%s.pvecbak" % (re.sub(r"[^A-Za-z0-9-]", "", socket.gethostname()) or "appliance",
                                            time.strftime("%Y%m%d-%H%M"))
        return {"filename": name, "data": base64.b64encode(blob).decode()}

    # -- tenants ------------------------------------------------------------------------
    def h_tenants(self, user, _m, _body, _q):
        return self.guard.context(user, self.priv(user, "Permissions.Modify"))

    def h_tenant_write(self, user, m, body, query):
        if not self.priv(user, "Permissions.Modify"):
            raise ApiError(403, "Mandanten können nur SSO-Administratoren (Permissions.Modify) verwalten")
        tid, repair = m.group(1), bool(m.group(2))
        prov = tenancy.Provisioner(self.sso, self.inv)
        cids = set(self.inv.connections())
        with self.tenant_admin_lock:
            all_tenants = self.tenants.all()
            existing = all_tenants.get(tid) if tid else None
            if tid and existing is None:
                raise ApiError(404, "Mandant nicht gefunden")
            if self.method == "DELETE":
                prov.remove(existing, delete_users=qs_get(query, "users") == "1")
                self.tenants.delete(tid)
                log.info("tenant %s deleted by %s (%s)", tid, user, "; ".join(prov.log) or "-")
                return {"log": prov.log}
            if repair:
                spec, action = existing, "repaired"
            else:
                spec = tenancy.normalize_spec(body, tid, all_tenants, existing, known_cids=cids)
                action = "updated" if tid else "created"
            if not tid:
                if spec["id"] in all_tenants:
                    raise ApiError(409, "Ein Mandant mit der ID „%s“ existiert bereits" % spec["id"])
                if spec["id"] + "-admins" in self.sso.data()["groups"]:
                    raise ApiError(409, "Es gibt bereits SSO-Gruppen mit diesem Namen")
            self.tenants.put(spec)
            try:
                prov.apply(spec)
            except PveError as exc:
                log.warning("tenant %s %s by %s, provisioning incomplete: %s", spec["id"], action, user, exc.message)
                raise ApiError(502, "Mandant gespeichert, Einrichtung unvollständig: %s" % exc.message) from exc
            if repair:
                self.inv.request_sync("repair")
            log.info("tenant %s %s by %s (%s)", spec["id"], action, user, "; ".join(prov.log) or "-")
            self.clear_caps()
            return {"tenant": spec, "log": prov.log}

    # ===================================================================
    # Gateway /api2/json/*
    # ===================================================================
    @staticmethod
    def canonical(path):
        """The path as Proxmox VE sees it (decoded, no empty segments): all checks use this form."""
        return re.sub(r"/+", "/", urllib.parse.unquote(path or "/"))

    def route(self, apipath, query, body):
        """(connection, node or None) that answers a request."""
        m = NODE_PATH_RE.match(apipath)
        if m:
            cid = self.inv.node_owner(m.group(1))
            if not cid:
                raise ApiError(404, "Host „%s“ ist nicht im Inventar" % m.group(1))
            return cid, m.group(1)
        conns = self.inv.connections()
        if not conns:
            raise ApiError(503, "Es ist noch kein Host verbunden – unter „Hosts & Cluster“ einen Host hinzufügen")
        hdr = self.headers.get("X-PVE-Connection")
        if hdr:
            if hdr not in conns:
                raise ApiError(400, "Unbekannte Verbindung „%s“" % hdr)
            return hdr, None
        if apipath.rstrip("/") == "/pools":
            vms = qs_get(query, "vms") or qs_get((body or b"").decode("utf-8", "replace"), "vms") or ""
            owners = {cid for v in re.split(r"[,;\s]+", vms) if v.isdigit() for cid in self.inv.vmid_owners(int(v))}
            if len(owners) == 1:
                return owners.pop(), None
        if len(conns) == 1:
            return next(iter(conns)), None
        raise ApiError(400, "Bitte oben eine Verbindung (Cluster/Host) wählen – diese Einstellung gilt pro Verbindung")

    def gateway(self, target):
        user = self.session_user()
        if not user:
            return self.send_error_json(401, "authentication failure")
        m = API_PATH_RE.match(target)
        if not m:
            return self.send_error_json(400, "Bad Request")
        apipath, query = self.canonical(m.group(2)), m.group(3) or ""
        key = apipath.rstrip("/") or "/"
        if self.command not in ("GET", "HEAD") and not self.csrf_ok(user):
            return self.send_error_json(401, "Permission check failed (invalid CSRF token)")
        if apipath.startswith("/access") and not (self.command == "GET" and key == "/access/permissions"):
            return self.send_error_json(403, "Benutzer und Rechte werden in der Appliance verwaltet (Zugriff → SSO)")
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.gateway_ws(user, apipath, target)
        if self.command == "GET" and key in AGGREGATES and not (key == "/pools" and self.headers.get("X-PVE-Connection")):
            return self.aggregate(user, key, query)
        length = self.request_length()
        if length is None:
            return self.send_error_json(411, "Length Required")
        body = self.read_exact(length) if length <= BUFFER_LIMIT else None
        cid, node = self.route(apipath, query, body)

        gate = None
        create, guest_op = tenancy.CREATE_RE.match(apipath), tenancy.GUEST_OP_RE.match(apipath)
        if self.command in ("POST", "PUT") and (create or guest_op):
            if body is None:
                return self.send_error_json(413, "Request Entity Too Large")
            ctype = self.headers.get("Content-Type", "")
            if self.command == "POST" and (create or guest_op.group(4) == "clone"):
                place = None if create else tenancy.parse_params(query, body, ctype).get("target")
                if (place or node) in self.settings.load()["maintenance"]:
                    raise ApiError(409, "Der Host befindet sich im Wartungsmodus und nimmt keine neuen Instanzen an")
            try:
                gate = self.guard.check(user, cid, self.command, apipath, query, body, ctype,
                                        lambda meth, p, params=None: self.user_call(cid, user, meth, p, params, node=node))
            except tenancy.QuotaError as exc:
                log.info("tenant limit: %s %s by %s: %s", self.command, apipath, user, exc.message)
                raise
            if gate is not None and gate.body is not None:
                body = gate.body
                length = len(body)

        conn = self.inv.connection(cid)
        resp = None
        try:
            resp = self._forward(conn, node, target, body, length, self.inv.user_token(cid, user))
            if resp.status == 401 and body is not None:
                resp.read()
                resp = self._forward(conn, node, target, body, length, self.inv.user_token(cid, user, force=True))
        finally:
            if gate is not None:
                gate.finish(resp is not None and 200 <= resp.status < 300)
        try:
            self._relay(resp)
        except (OSError, http.client.HTTPException):
            self._close_up(cid)
            raise QuietAbort() from None
        if resp.will_close:
            self._close_up(cid)
        return None

    def _close_up(self, cid):
        item = self._ups.pop(cid, None)
        if item:
            with contextlib.suppress(OSError):
                item[0].close()

    def _forward(self, conn, node, target, body, length, token):
        """Sends the request to the connection; body None = stream it from the client."""
        headers = [(k, v) for k, v in self.headers.items() if k.lower() not in DROP_HEADERS]
        headers += [("Authorization", pve.token_header(*token)), ("X-Forwarded-For", self.client_ip()),
                    ("X-Forwarded-Proto", "https")]
        if length or self.command in ("POST", "PUT", "PATCH"):
            headers.append(("Content-Length", str(length)))
        for attempt in (1, 2):
            cached = self._ups.get(conn.id)
            reused = (attempt == 1 and cached is not None and body is not None
                      and (node is None or cached[1].node == node or len(conn.endpoints) == 1))
            try:
                if reused:
                    up, ep = cached
                else:
                    self._close_up(conn.id)
                    up, ep = conn.open_http(node, timeout=UP_TIMEOUT)
                    self._ups[conn.id] = (up, ep)
                up.putrequest(self.command, target, skip_host=True, skip_accept_encoding=True)
                up.putheader("Host", ep.address())
                for k, v in headers:
                    up.putheader(k, v)
                up.endheaders()
                for chunk in self.read_body(length) if body is None else [body] if body else []:
                    up.send(chunk)
                return up.getresponse()
            except (OSError, http.client.HTTPException) as exc:
                self._close_up(conn.id)
                # A kept connection may have been closed by the host. After a failure on a fresh
                # one only reads are repeated: the host may already be executing a write.
                if attempt == 1 and body is not None and (reused or self.command in ("GET", "HEAD")):
                    if not reused:
                        conn.mark(ep, False)  # try the next endpoint
                    continue
                log.error("upstream error %s %s via %s: %s", self.command, target.split("?")[0], conn.name, exc)
                raise PveError(502, "„%s“ nicht erreichbar (%s)" % (conn.name, exc)) from exc
        return None

    def _relay(self, resp):
        self.send_response(resp.status, latin1(resp.reason) or None)
        length = resp.getheader("Content-Length")
        for k, v in resp.getheaders():
            lk = k.lower()
            if lk in HOP_HEADERS or lk in ("content-length", "server", "date", "set-cookie"):
                continue
            self.send_header(k, v)
        if length is not None:
            self.send_header("Content-Length", length)
        no_body = self.command == "HEAD" or resp.status in (204, 304) or resp.status < 200
        chunked = length is None and not no_body and self.request_version == "HTTP/1.1"
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif length is None and not no_body:
            self.close_connection = True
        self.end_headers()
        if no_body:
            resp.read()
            return
        sent = 0
        while chunk := resp.read1(CHUNK):
            self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
            sent += len(chunk)
        if chunked:
            self.wfile.write(b"0\r\n\r\n")
        elif length is not None and sent != int(length):
            raise ConnectionError("upstream closed early")

    # -- aggregation over all connections -------------------------------------------
    def _each(self, user, path, params):
        conns = self.inv.connections()

        def one(cid):
            try:
                return cid, self.user_call(cid, user, "GET", path, params, timeout=30), None
            except (PveError, ApiError) as exc:
                return cid, None, exc.message

        return list(self.pool.map(one, sorted(conns)))

    def aggregate(self, user, key, query):
        params = {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}
        if key == "/cluster/nextid":
            node = params.get("node")
            conns = self.inv.connections()
            cid = self.inv.node_owner(node) if node else self.headers.get("X-PVE-Connection")
            if node and not cid:
                raise ApiError(404, "Host nicht gefunden: %s" % node)
            if not cid and len(conns) != 1:
                raise ApiError(400, "Bitte einen Zielhost für die VMID-Prüfung wählen")
            return self.next_id(user, cid or next(iter(conns)), params.get("vmid"))
        results = self._each(user, key, params)
        failed = [cid for cid, _d, err in results if err]
        if failed and len(failed) == len(results):
            raise ApiError(502, "Keine Verbindung erreichbar: %s" % results[0][2])
        out = []
        if key == "/pools":
            merged = {}
            for cid, data, _err in results:
                for p in data or []:
                    e = merged.setdefault(p.get("poolid"), dict({k: v for k, v in p.items() if k != "members"}, connections=[]))
                    e["connections"].append(cid)
                    if p.get("members") is not None:
                        e["members"] = e.get("members", []) + [dict(x, connection=cid) for x in p["members"]]
            out = sorted(merged.values(), key=lambda x: x.get("poolid") or "")
        else:
            for cid, data, _err in results:
                for item in data or []:
                    if isinstance(item, dict):
                        item = dict(item, connection=cid)
                        if key == "/cluster/resources" and inventory_mod.is_guest(item):
                            item["id"] = "%s:%s" % (cid, item.get("id", "%s/%s" % (item.get("type"), item.get("vmid"))))
                    out.append(item)
            if key == "/cluster/tasks":
                out.sort(key=lambda t: -(t.get("starttime") or 0))
        extra = [("X-PVE-Cloud-Partial", ",".join(failed))] if failed else ()
        return self.send_json(200, {"data": out}, extra=extra)

    def next_id(self, user, cid, wanted):
        """Next free VMID of a connection, or whether `wanted` is free there."""
        if wanted and not wanted.isdigit():
            raise ApiError(400, "Parameter verification failed.", {"vmid": "ungültig"})
        try:
            data = self.user_call(cid, user, "GET", "/cluster/nextid", {"vmid": wanted or None})
        except PveError as err:
            if wanted and err.status == 400:
                raise ApiError(400, "VM %s ist auf dieser Verbindung bereits vergeben" % wanted,
                               {"vmid": "VM %s ist bereits vergeben" % wanted}) from err
            raise
        return self.send_json(200, {"data": str(data)})

    # -- websockets, console, static assets of the hosts -----------------------------------
    def gateway_ws(self, user, apipath, target):
        m = NODE_PATH_RE.match(apipath)
        if not m:
            raise ApiError(400, "WebSocket nur für Knoten-Pfade")
        node = m.group(1)
        cid = self.inv.node_owner(node)
        if not cid:
            raise ApiError(404, "Host nicht im Inventar")
        token = self.inv.user_token(cid, user)
        up, ep = self.inv.connection(cid).open_socket(node)
        lines = ["%s %s HTTP/1.1" % (self.command, target), "Host: %s" % ep.address()]
        for k, v in self.headers.items():
            if k.lower() in ("host", "cookie", "authorization", "x-pve-connection", "x-forwarded-for", "forwarded", "origin"):
                continue
            lines.append("%s: %s" % (k, v))
        lines.append("Authorization: %s" % pve.token_header(*token))
        lines.append("X-Forwarded-For: %s" % self.client_ip())
        self.close_connection = True
        try:
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
            self.connection.settimeout(None)
            up.settimeout(None)
            tunnel(self.connection, up)
        finally:
            with contextlib.suppress(OSError):
                up.close()

    def console(self, query):
        user = self.session_user()
        if not user:
            return self.send_text(401, "Nicht angemeldet")
        ctype = qs_get(query, "console", "")
        if ctype not in CONSOLE_TYPES or not (qs_get(query, "novnc") or qs_get(query, "xtermjs")):
            return self.send_text(400, "invalid console parameters")
        node = qs_get(query, "node")
        cid = self.inv.node_owner(node) if node else next(iter(sorted(self.inv.connections())), None)
        if not cid:
            return self.send_text(404, "unknown node")
        up, ep = self.inv.connection(cid).open_http(node, timeout=30)
        try:
            up.request("GET", "/?" + query, headers={"Host": ep.address(), "Accept-Encoding": "identity"})
            resp = up.getresponse()
            html = resp.read().decode("utf-8", "replace")
        except (OSError, http.client.HTTPException) as exc:
            log.warning("console page of %s: %s", ep.address(), exc)
            return self.send_text(502, "console page not available")
        finally:
            up.close()
        if resp.status != 200:
            return self.send_text(502, "console page not available")
        tokenid = "%s!%s" % (sso_mod.pve_user(user), sso_mod.USER_TOKEN)
        csrf = self.sso.csrf_token(user)
        if not re.fullmatch(r"[A-Za-z0-9@.!_-]+", tokenid) or not re.fullmatch(r"[A-Za-z0-9:_-]+", csrf):
            return self.send_text(500, "invalid session")
        html = re.sub(r"PVE\.UserName = '[^']*';", "PVE.UserName = '%s';" % tokenid, html, count=1)
        html = re.sub(r"PVE\.CSRFPreventionToken = '[^']*';", "PVE.CSRFPreventionToken = '%s';" % csrf, html, count=1)
        return self.send_bytes(200, html.encode("utf-8"), "text/html; charset=utf-8")

    def static_proxy(self):
        """Files of the console pages (noVNC, xterm.js) from any reachable host."""
        conns = self.inv.connections()
        for conn in sorted(conns.values(), key=lambda c: (not self.inv.entry(c.id).get("ok"), c.id)):
            try:
                up, ep = conn.open_http(timeout=30)
            except PveError:
                continue
            try:
                up.request(self.command, self.path, headers={
                    "Host": ep.address(), "Accept-Encoding": self.headers.get("Accept-Encoding", "identity")})
                resp = up.getresponse()
            except (OSError, http.client.HTTPException):
                up.close()
                continue
            try:
                return self._relay(resp)
            finally:
                up.close()
        return self.send_text(502, "no host reachable") if conns else self.send_text(404, "Not Found")


SEG = r"([^/]+)"
NODE = r"([A-Za-z0-9._-]+)"
Handler.ROUTES = [(method, re.compile("^" + pattern + "$"), name, auth) for method, pattern, name, auth in [
    ("GET", "/cloud/config\\.json", "h_config", False),
    ("GET", "/cloud/setup", "h_setup_get", False),
    ("POST", "/cloud/setup", "h_setup", False),
    ("POST", "/cloud/setup/restore", "h_setup_restore", False),
    ("POST", "/cloud/setup/complete", "h_setup_complete", True),
    ("POST", "/cloud/login", "h_login", False),
    ("POST", "/cloud/logout", "h_logout", False),
    ("GET", "/cloud/session", "h_session", False),
    ("POST", "/cloud/session", "h_renew", True),
    ("GET", "/cloud/account", "h_account", True),
    ("PUT", "/cloud/account", "h_account_put", True),
    ("POST", "/cloud/account/password", "h_account_password", True),
    ("POST", "/cloud/account/totp", "h_totp_begin", True),
    ("PUT", "/cloud/account/totp", "h_totp_enable", True),
    ("DELETE", "/cloud/account/totp", "h_totp_disable", True),
    ("GET", "/cloud/keys", "h_keys", True),
    ("POST", "/cloud/keys", "h_keys_add", True),
    ("DELETE", "/cloud/keys/" + SEG, "h_keys_del", True),
    ("GET", "/cloud/sso/users", "h_sso_users", True),
    ("POST", "/cloud/sso/users", "h_sso_user_create", True),
    ("PUT", "/cloud/sso/users/" + SEG, "h_sso_user_update", True),
    ("DELETE", "/cloud/sso/users/" + SEG, "h_sso_user_delete", True),
    ("POST", "/cloud/sso/users/" + SEG + "/password", "h_sso_user_password", True),
    ("DELETE", "/cloud/sso/users/" + SEG + "/totp", "h_sso_user_totp", True),
    ("GET", "/cloud/sso/groups", "h_sso_groups", True),
    ("POST", "/cloud/sso/groups", "h_sso_group_create", True),
    ("PUT", "/cloud/sso/groups/" + SEG, "h_sso_group_update", True),
    ("DELETE", "/cloud/sso/groups/" + SEG, "h_sso_group_delete", True),
    ("GET", "/cloud/sso/roles", "h_sso_roles", True),
    ("GET", "/cloud/sso/privileges", "h_sso_privs", True),
    ("POST", "/cloud/sso/roles", "h_sso_role_create", True),
    ("PUT", "/cloud/sso/roles/" + SEG, "h_sso_role_update", True),
    ("DELETE", "/cloud/sso/roles/" + SEG, "h_sso_role_delete", True),
    ("GET", "/cloud/sso/acl", "h_sso_acl", True),
    ("PUT", "/cloud/sso/acl", "h_sso_acl_put", True),
    ("GET", "/cloud/sso/objects", "h_sso_objects", True),
    ("GET", "/cloud/pbs/" + SEG + "/(snapshots|status|tasks)", "h_pbs_admin", True),
    ("POST", "/cloud/pbs/" + SEG + "/(verify|gc)", "h_pbs_admin", True),
    ("GET", "/cloud/pbs", "h_pbs", True),
    ("POST", "/cloud/pbs", "h_pbs_add", True),
    ("POST", "/cloud/pbs/" + SEG + "/(refresh|attach)", "h_pbs_refresh", True),
    ("DELETE", "/cloud/pbs/" + SEG, "h_pbs_delete", True),
    ("GET", "/cloud/pfsense()", "h_pfsense", True),
    ("POST", "/cloud/pfsense()", "h_pfsense", True),
    ("PUT", "/cloud/pfsense/([0-9a-f]+)", "h_pfsense", True),
    ("DELETE", "/cloud/pfsense/([0-9a-f]+)", "h_pfsense", True),
    ("GET", "/cloud/pfsense/([0-9a-f]+)/([a-z]+)", "h_pfsense_objects", True),
    ("POST", "/cloud/pfsense/([0-9a-f]+)/([a-z]+)", "h_pfsense_objects", True),
    ("PUT", "/cloud/pfsense/([0-9a-f]+)/([a-z]+)", "h_pfsense_objects", True),
    ("DELETE", "/cloud/pfsense/([0-9a-f]+)/([a-z]+)", "h_pfsense_objects", True),
    ("GET", "/cloud/connections", "h_conns", True),
    ("POST", "/cloud/connections/probe", "h_conn_probe", True),
    ("POST", "/cloud/connections", "h_conn_add", True),
    ("PUT", "/cloud/connections/" + SEG, "h_conn_update", True),
    ("DELETE", "/cloud/connections/" + SEG, "h_conn_delete", True),
    ("POST", "/cloud/connections/" + SEG + "/sync", "h_conn_sync", True),
    ("GET", "/cloud/placement", "h_placement", True),
    ("POST", "/cloud/migrate", "h_migrate", True),
    ("GET", "/cloud/maintenance/" + NODE, "h_maintenance", True),
    ("POST", "/cloud/maintenance/" + NODE, "h_maintenance", True),
    ("DELETE", "/cloud/maintenance/" + NODE, "h_maintenance", True),
    ("GET", "/cloud/instance-folders", "h_instance_folders", True),
    ("PUT", "/cloud/instance-folders", "h_instance_folders", True),
    ("GET", "/cloud/appliance", "h_appliance", True),
    ("GET", "/cloud/network-labels", "h_network_labels", True),
    ("PUT", "/cloud/network-labels", "h_network_labels", True),
    ("PUT", "/cloud/appliance/settings", "h_appliance_settings", True),
    ("POST", "/cloud/appliance/certificate", "h_appliance_certificate", True),
    ("POST", "/cloud/appliance/export", "h_appliance_export", True),
    ("GET", "/cloud/tenants", "h_tenants", True),
    ("POST", "/cloud/tenants()()", "h_tenant_write", True),
    ("POST", "/cloud/tenants/([a-z0-9-]+)(/repair)", "h_tenant_write", True),
    ("PUT", "/cloud/tenants/([a-z0-9-]+)()", "h_tenant_write", True),
    ("DELETE", "/cloud/tenants/([a-z0-9-]+)()", "h_tenant_write", True),
]]


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            with contextlib.suppress(OSError):
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socketserver.TCPServer.server_bind(self)  # without the reverse lookup of HTTPServer
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (QuietAbort, OSError)):
            log.exception("unhandled error for %s", client_address)


def build(state_dir=None):
    """Creates the shared objects (also used by the tests)."""
    state = state_dir or CFG["state_dir"]
    os.makedirs(state, mode=0o700, exist_ok=True)
    key = read_secret_file(os.path.join(state, "session.key"))
    Handler.settings = appliance_mod.Settings(state)
    Handler.folder_file = JsonFile(os.path.join(state, "instance-folders.json"), {"users": {}})
    Handler.maintenance_jobs = set()
    sso = sso_mod.Sso(os.path.join(state, "sso.json"), key, issuer=Handler.settings.load().get("brand") or CFG["brand"])
    inv = inventory_mod.Inventory(state, sso)
    sso.on_change = inv.request_sync
    inv.on_synced = Handler.clear_caps
    Handler.sso, Handler.inv, Handler.firewalls = sso, inv, pfsense.Pfsense(inv.secrets)
    Handler.tenants = tenancy.TenantStore(state)
    Handler.guard = tenancy.Guard(Handler.tenants, inv, sso)
    Handler.keys = KeyStore(state)
    Handler.limiter = LoginLimiter(CFG["login_max_failures"], CFG["login_window"])
    Handler.files = StaticFiles(CFG["webroot"])
    Handler.pool = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="gw")
    return sso, inv


def ensure_setup_code(sso):
    """First start: a one-time code (shown in the container log) protects the setup wizard."""
    if not sso.needs_setup():
        return
    path = CFG["setup_code_file"]
    if not os.path.isfile(path):
        write_file(path, ("-".join(secrets.token_hex(2).upper() for _ in range(4)) + "\n").encode())
    with open(path, "r", encoding="utf-8") as fh:
        code = fh.read().strip()
    bar = "=" * 64
    log.warning("\n%s\n  PVE Cloud Appliance: Ersteinrichtung\n  Rufen Sie https://<IP-Adresse>/ auf und geben Sie diesen\n"
                "  Einrichtungscode ein:   %s\n%s", bar, code, bar)


def restart_process():
    """Re-executes the server (after a restore); the PID stays, Docker sees no restart."""
    log.warning("restarting")
    logging.shutdown()
    os.execv(sys.executable, [sys.executable, "-I", os.path.abspath(__file__)] + sys.argv[1:])


class RedirectHandler(BaseHTTPRequestHandler):
    """Plain HTTP (port 80 of the container host): redirect to HTTPS."""
    server_version = "pve-cloud"
    sys_version = ""

    def _go(self):
        host = (self.headers.get("Host") or "").strip()
        m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.\-]+)(?::\d+)?", host)
        if not m:
            self.send_error(400)
            return
        port = int(CFG["public_port"] or 443)
        path = self.path if re.fullmatch(r"/[\x21-\x7e]*", self.path or "") else "/"
        self.send_response(301)
        self.send_header("Location", "https://%s%s%s" % (m.group(1), "" if port == 443 else ":%d" % port, path))
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = _go

    def log_message(self, *_args):
        return


def make_server(listen, port, handler):
    def bind(address, family):
        return type("S", (Server,), {"address_family": family})((address, port), handler)
    try:
        return bind(listen, socket.AF_INET6 if ":" in listen else socket.AF_INET)
    except OSError as exc:
        if listen != "::":
            raise
        log.warning("IPv6 not available (%s), falling back to 0.0.0.0", exc)
        return bind("0.0.0.0", socket.AF_INET)


def main():
    logging.basicConfig(level=logging.DEBUG if CFG.get("debug") else logging.INFO,
                        format="%(levelname)s: %(message)s", stream=sys.stderr)
    ensure_certificate(CFG["cert"], CFG["key"], CFG.get("tls_san"))
    Handler.tls = TLSManager(CFG["cert"], CFG["key"])
    sso, inv = build()
    ensure_setup_code(sso)
    inv.start()
    inv.request_sync("startup")

    listen = CFG["listen"]
    srv = make_server(listen, int(CFG["port"]), Handler)
    redirect = None
    if int(CFG["http_port"] or 0):
        redirect = make_server(listen, int(CFG["http_port"]), RedirectHandler)
        threading.Thread(target=redirect.serve_forever, kwargs={"poll_interval": 1.0}, name="http", daemon=True).start()

    def stop(_signum, _frame):
        inv.stop()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("PVE Cloud Appliance %s (%s) listening on https port %d%s (%d connection(s))", VERSION,
             appliance_mod.runtime(), int(CFG["port"]),
             ", http port %d (redirect)" % int(CFG["http_port"]) if redirect else "", len(inv.specs()))
    srv.serve_forever(poll_interval=1.0)
    srv.server_close()


if __name__ == "__main__":
    main()
