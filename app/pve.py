"""Proxmox VE API client with certificate pinning and endpoint failover."""

import hashlib
import http.client
import json
import logging
import os
import ssl
import tempfile
import threading
import time
import urllib.parse

log = logging.getLogger("pve-cloud")

DEFAULT_PORT = 8006


class PveError(Exception):
    def __init__(self, status, message, errors=None):
        super().__init__(message)
        self.status = int(status)
        self.message = str(message).strip() or "HTTP %d" % status
        self.errors = errors


class CertificateMismatch(PveError):
    def __init__(self, host, expected, got):
        super().__init__(
            495, "Zertifikat von %s hat sich geändert (erwartet %s…, erhalten %s…). "
                 "Bitte die Verbindung prüfen." % (host, expected[:23], got[:23]))
        self.got = got


def _insecure_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # trust is established by fingerprint pinning
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


CTX = _insecure_context()


def fingerprint_of(der):
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def normalize_fingerprint(fp):
    hexs = "".join(c for c in str(fp or "").upper() if c in "0123456789ABCDEF")
    if len(hexs) != 64:
        raise ValueError("Ungültiger SHA-256-Fingerabdruck")
    return ":".join(hexs[i:i + 2] for i in range(0, 64, 2))


def describe_certificate(der):
    """Subject/issuer/validity of a DER certificate (best effort, no verification)."""
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        decoded = ssl._ssl._test_decode_cert(path)  # pylint: disable=protected-access
    except Exception:  # noqa: BLE001
        decoded = {}
    finally:
        os.unlink(path)

    def name(seq):
        return ", ".join("%s=%s" % pair for rdn in seq or () for pair in rdn)

    return {
        "fingerprint": fingerprint_of(der),
        "subject": name(decoded.get("subject")), "issuer": name(decoded.get("issuer")),
        "not_before": decoded.get("notBefore"), "not_after": decoded.get("notAfter"),
        "san": [v for _, v in decoded.get("subjectAltName", ())],
    }


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that only accepts a server certificate with a known fingerprint."""

    def __init__(self, host, port, fingerprint, timeout):
        super().__init__(host, port, context=CTX, timeout=timeout)
        self.expected = fingerprint

    def connect(self):
        super().connect()
        got = fingerprint_of(self.sock.getpeercert(binary_form=True))
        if self.expected and got != self.expected:
            self.sock.close()
            self.sock = None
            raise CertificateMismatch(self.host, self.expected, got)


def probe_certificate(host, port=DEFAULT_PORT, timeout=10):
    """Connects without verification and describes the server certificate."""
    conn = PinnedHTTPSConnection(host, int(port), None, timeout)
    try:
        conn.connect()
        return describe_certificate(conn.sock.getpeercert(binary_form=True))
    finally:
        conn.close()


def encode_params(params):
    return urllib.parse.urlencode({k: int(v) if isinstance(v, bool) else v
                                   for k, v in (params or {}).items() if v is not None}, doseq=True)


def token_header(tokenid, secret):
    return "PVEAPIToken=%s=%s" % (tokenid, secret)


def exchange(host, port, fingerprint, method, url, body=None, headers=None, timeout=30):
    """One pinned HTTPS request. Returns (status, reason, JSON object of the answer or {}).

    Status 502 means that the request may be repeated on another endpoint: it was either not
    sent at all or only reads. A write whose answer got lost is reported as 504 instead.
    """
    conn = PinnedHTTPSConnection(host, port, fingerprint, timeout)
    sent = False
    try:
        conn.connect()
        sent = True
        conn.request(method, url, body=body, headers=dict(headers or {}, Accept="application/json"))
        resp = conn.getresponse()
        raw = resp.read()
    except (OSError, http.client.HTTPException) as exc:
        if sent and method != "GET":
            raise PveError(504, "Keine Antwort von %s:%s (%s)" % (host, port, exc)) from exc
        raise PveError(502, "%s:%s nicht erreichbar (%s)" % (host, port, exc)) from exc
    finally:
        conn.close()
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = None
    return resp.status, resp.reason, payload if isinstance(payload, dict) else {}


def request(host, port, fingerprint, method, path, params=None, auth=None, cookie=None, csrf=None,
            timeout=30, client_ip=None):
    """One API call. `path` is relative to /api2/json. Returns `data`; errors as in exchange()."""
    query = encode_params(params)
    url = "/api2/json" + path
    body = None
    headers = {}
    if method in ("GET", "DELETE"):
        if query:
            url += ("&" if "?" in url else "?") + query
    else:
        body = query.encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if auth:
        headers["Authorization"] = auth
    if cookie:
        headers["Cookie"] = "PVEAuthCookie=" + urllib.parse.quote(cookie, safe="")
    if csrf:
        headers["CSRFPreventionToken"] = csrf
    if client_ip:
        headers["X-Forwarded-For"] = client_ip
    status, reason, payload = exchange(host, port, fingerprint, method, url, body, headers, timeout)
    if status >= 400:
        raise PveError(status, payload.get("message") or reason, payload.get("errors"))
    return payload.get("data")


class Endpoint:
    __slots__ = ("host", "port", "node", "fingerprint")

    def __init__(self, host, port=DEFAULT_PORT, node=None, fingerprint=None):
        self.host = host
        self.port = int(port or DEFAULT_PORT)
        self.node = node
        self.fingerprint = fingerprint

    @classmethod
    def from_dict(cls, d):
        return cls(d["host"], d.get("port", DEFAULT_PORT), d.get("node"), d.get("fingerprint"))

    def address(self):
        return "[%s]:%d" % (self.host, self.port) if ":" in self.host else "%s:%d" % (self.host, self.port)


class Connection:
    """A Proxmox VE cluster or standalone host with one or more API endpoints."""

    RETRY_AFTER = 30  # seconds an endpoint is skipped after a failure

    def __init__(self, cid, name, endpoints, service_token=None):
        self.id = cid
        self.name = name
        self.endpoints = [e if isinstance(e, Endpoint) else Endpoint.from_dict(e) for e in endpoints]
        self.service_token = service_token  # (tokenid, secret)
        self._failed = {}
        self._lock = threading.Lock()
        self.last_endpoint = None

    def ordered_endpoints(self, node=None):
        now = time.monotonic()
        with self._lock:
            failed = dict(self._failed)
        eps = list(self.endpoints)
        eps.sort(key=lambda e: (
            0 if node and e.node == node else 1,
            1 if now - failed.get(e.host, -1e9) < self.RETRY_AFTER else 0,
            0 if e is self.last_endpoint else 1,
        ))
        return eps

    def mark(self, ep, ok):
        with self._lock:
            if ok:
                self._failed.pop(ep.host, None)
                self.last_endpoint = ep
            else:
                self._failed[ep.host] = time.monotonic()

    def call(self, method, path, params=None, token=None, timeout=30, node=None, client_ip=None):
        """API call with the given token (default: service account); tries all endpoints."""
        tok = token or self.service_token
        if not tok:
            raise PveError(503, "Verbindung „%s“ hat kein Dienstkonto" % self.name)
        auth = token_header(*tok)
        last = None
        for ep in self.ordered_endpoints(node):
            try:
                data = request(ep.host, ep.port, ep.fingerprint, method, path, params, auth=auth,
                               timeout=timeout, client_ip=client_ip)
                self.mark(ep, True)
                return data
            except CertificateMismatch:
                self.mark(ep, False)
                raise
            except PveError as exc:
                if exc.status != 502:
                    self.mark(ep, True)
                    raise
                self.mark(ep, False)
                last = exc
        raise last or PveError(502, "Keine Endpunkte für „%s“" % self.name)

    def open_http(self, node=None, timeout=600):
        """A pinned HTTPSConnection to the best endpoint (caller handles errors/failover)."""
        for ep in self.ordered_endpoints(node):
            conn = PinnedHTTPSConnection(ep.host, ep.port, ep.fingerprint, timeout)
            try:
                conn.connect()
            except CertificateMismatch:
                self.mark(ep, False)
                raise
            except OSError as exc:
                log.warning("endpoint %s of %s unreachable: %s", ep.address(), self.name, exc)
                self.mark(ep, False)
                continue
            self.mark(ep, True)
            return conn, ep
        raise PveError(502, "Kein Endpunkt von „%s“ erreichbar" % self.name)

    def open_socket(self, node=None, timeout=15):
        """Like open_http(), but only the connected TLS socket."""
        conn, ep = self.open_http(node, timeout)
        return conn.sock, ep
