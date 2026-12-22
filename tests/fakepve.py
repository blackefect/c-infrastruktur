"""A tiny in-memory Proxmox VE / Backup Server for the tests (TLS, tokens, guests, tasks)."""

import json
import os
import re
import ssl
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import appliance
import pve
from pveroles import BUILTIN_ROLES

GiB = 1024 ** 3


class Refuse(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class FakePve:
    """One cluster (or standalone host) that answers for all of its nodes."""

    handler = None  # another request handler

    def __init__(self, name, nodes, cluster=False):
        self.name, self.nodes = name, list(nodes)
        self.cluster = cluster
        self.guests = {}        # vmid -> {type, node, status, pool, config}
        self.pools = {}         # poolid -> {comment, storage, network}
        self.users = {"root@pam": {"enable": 1, "comment": "", "tokens": {"admin": "root-secret"}, "groups": []}}
        self.groups, self.acl = {}, {}
        self.roles = {k: ",".join(v) for k, v in BUILTIN_ROLES.items()}
        self.domains = [{"realm": "pam", "type": "pam"}, {"realm": "pve", "type": "pve"}]
        self.storages = [{"storage": "local", "type": "dir", "content": "iso,vztmpl,backup,import"},
                         {"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir"}]
        self.tasks = {}
        self.calls = []         # (method, path, params, user)
        self.next_status = []   # exit status of the next tasks (default OK)
        self.vault = None       # datastores of a Backup Server
        self._serve()

    def _serve(self):
        self.dir = tempfile.mkdtemp()
        cert, key = os.path.join(self.dir, "c.pem"), os.path.join(self.dir, "k.pem")
        appliance.self_signed(cert, key, ["127.0.0.1"], self.name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        fake = self

        class Bound(self.handler or Handler):
            host = fake

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Bound)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_args: None  # clients close kept connections
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        self.fingerprint = pve.probe_certificate("127.0.0.1", self.port)["fingerprint"]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    # ---------------------------------------------------------------- state
    def add_guest(self, vmid, node, gtype="qemu", status="running", pool=None, **config):
        base = {"name": "g%d" % vmid, "cores": 1, "memory": 1024} if gtype == "qemu" else {"hostname": "g%d" % vmid, "cores": 1, "memory": 512}
        self.guests[vmid] = {"type": gtype, "node": node, "status": status, "pool": pool, "config": dict(base, **config)}

    def task(self, kind, node, vmid="", done=None):
        upid = "UPID:%s:%08X:0:%X:%s:%s:root@pam:" % (node, len(self.tasks) + 1, int(time.time()), kind, vmid)
        status = self.next_status.pop(0) if self.next_status else "OK"
        if status == "OK" and done:
            done()
        self.tasks[upid] = {"upid": upid, "node": node, "type": kind, "id": str(vmid), "user": "root@pam",
                            "status": "stopped", "exitstatus": status, "starttime": int(time.time()), "endtime": int(time.time())}
        return upid

    # ------------------------------------------------------------------ API
    def authorize(self, header, cookie):
        m = re.fullmatch(r"P[VB][EB]?S?APIToken=([^!]+)!([^=:]+)[=:](.+)", header or "")
        if m:
            uid, name, secret = m.groups()
            if self.users.get(uid, {}).get("tokens", {}).get(name) == secret:
                return uid
        elif cookie == "PVEAuthCookie=TICKET":
            return "root@pam"
        raise Refuse(401, "authentication failure")

    def resources(self):
        out = [{"type": "node", "id": "node/" + n, "node": n, "status": "online", "cpu": 0.1, "maxcpu": 8,
                "mem": 4 * GiB, "maxmem": 32 * GiB, "disk": 10 * GiB, "maxdisk": 100 * GiB, "uptime": 1000} for n in self.nodes]
        for vmid, g in sorted(self.guests.items()):
            c = g["config"]
            out.append({"type": g["type"], "id": "%s/%d" % (g["type"], vmid), "vmid": vmid, "node": g["node"], "status": g["status"],
                        "name": c.get("name") or c.get("hostname"), "maxcpu": int(c.get("cores", 1)), "template": int(c.get("template", 0)),
                        "maxmem": int(c.get("memory", 512)) * 1024 ** 2, "mem": 256 * 1024 ** 2, "cpu": 0.02, "maxdisk": 8 * GiB,
                        "disk": 0, "uptime": 500 if g["status"] == "running" else 0, "tags": c.get("tags", ""),
                        **({"pool": g["pool"]} if g["pool"] else {})})
        for n in self.nodes:
            out += [{"type": "storage", "id": "storage/%s/%s" % (n, s["storage"]), "storage": s["storage"], "node": n, "status": "available",
                     "content": s["content"], "plugintype": s["type"], "shared": 0, "disk": 20 * GiB, "maxdisk": 200 * GiB} for s in self.storages]
        return out + [{"type": "pool", "id": "/pool/" + p, "pool": p} for p in sorted(self.pools)]

    def answer(self, method, path, params, user):
        def match(pattern):
            m = re.fullmatch(pattern, path)
            return m and m.groups()

        key = (method, path)
        if key == ("GET", "/version"):
            return {"version": "9.1.0", "release": "9.1"}
        if key == ("GET", "/cluster/status"):
            nodes = [{"type": "node", "name": n, "ip": "127.0.0.%d" % (i + 1), "local": int(i == 0), "online": 1} for i, n in enumerate(self.nodes)]
            return ([{"type": "cluster", "name": self.name, "nodes": len(nodes), "quorate": 1}] if self.cluster else []) + nodes
        if key == ("GET", "/cluster/resources"):
            return self.resources()
        if key == ("GET", "/cluster/tasks"):
            return list(self.tasks.values())
        if key == ("GET", "/cluster/nextid"):
            if params.get("vmid"):
                if int(params["vmid"]) in self.guests:
                    raise Refuse(400, "VM %s already exists" % params["vmid"])
                return params["vmid"]
            return str(next(i for i in range(100, 10 ** 6) if i not in self.guests))
        if key == ("GET", "/nodes"):
            return [dict(r, level="") for r in self.resources() if r["type"] == "node"]
        if key == ("GET", "/storage"):
            return self.storages
        if key == ("POST", "/storage"):
            self.storages.append({k: params[k] for k in ("storage", "type", "content")})
            return None
        if path.startswith("/access"):
            return self.access(method, path, params, match)
        if path == "/pools":
            return self.pool_call(method, params)
        m = match(r"/nodes/([^/]+)/status")
        if m:
            return {"cpuinfo": {"hvm": "1", "cpus": 8, "model": "Fake CPU", "sockets": 1, "cores": 4}, "pveversion": "pve-manager/9.1.0", "uptime": 1000,
                    "memory": {"used": 4 * GiB, "total": 32 * GiB, "free": 28 * GiB}, "loadavg": ["0.1", "0.1", "0.1"], "cpu": 0.1, "wait": 0,
                    "rootfs": {"used": 10 * GiB, "total": 100 * GiB}, "swap": {"used": 0, "total": 0}, "kversion": "Linux 6.17"}
        m = match(r"/nodes/([^/]+)/certificates/info")
        if m:
            return [{"filename": "pve-ssl.pem", "fingerprint": self.fingerprint}]
        m = match(r"/nodes/([^/]+)/tasks/([^/]+)/(status|log)")
        if m:
            return self.tasks[urllib.parse.unquote(m[1])] if m[2] == "status" else [{"n": 1, "t": "TASK OK"}]
        m = match(r"/nodes/([^/]+)/storage")
        if m:
            want = params.get("content")
            return [dict(s, active=1, enabled=1, avail=180 * GiB, total=200 * GiB, used=20 * GiB) for s in self.storages
                    if not want or want in s["content"].split(",")]
        m = match(r"/nodes/([^/]+)/(qemu|lxc)(?:/(\d+)(?:/(.+))?)?")
        if m:
            return self.guest_call(method, m[0], m[1], int(m[2] or params.get("vmid") or 0), m[3], bool(m[2]), params)
        if method == "GET":
            return []
        raise Refuse(501, "Method '%s %s' not implemented" % key)

    def access(self, method, path, params, match):
        if (method, path) == ("POST", "/access/ticket"):
            if params.get("password") != "root-password":
                raise Refuse(401, "authentication failure")
            return {"ticket": "TICKET", "CSRFPreventionToken": "CSRF", "username": params["username"]}
        if path == "/access/permissions":
            privs = dict.fromkeys(self.roles["Administrator"].split(","), 1)
            return {params["path"]: privs} if params.get("path") else {"/": privs}
        if path == "/access/domains":
            return self.domains if method == "GET" else self.domains.append(params)
        if match(r"/access/domains/(.+)"):
            self.domains = [d for d in self.domains if d["realm"] != match(r"/access/domains/(.+)")[0]]
            return None
        if path == "/access/acl":
            if method == "GET":
                return [{"path": p, "type": t, "ugid": u, "roleid": r, "propagate": v} for (p, t, u, r), v in self.acl.items()]
            for kind in ("users", "groups"):
                if params.get(kind):
                    key = (params["path"], kind[:-1], params[kind], params["roles"])
                    if params.get("delete") == "1":
                        self.acl.pop(key, None)
                    else:
                        self.acl[key] = int(params.get("propagate", 1))
            return None
        kind, _, rest = path[len("/access/"):].partition("/")
        ident, _, sub = urllib.parse.unquote(rest).partition("/")
        if kind == "users":
            if not ident:
                if method == "GET":
                    return [{"userid": k, "enable": v["enable"], "comment": v["comment"], "groups": ",".join(v["groups"]),
                             "tokens": [{"tokenid": t} for t in v["tokens"]], **{f: v.get(f, "") for f in ("firstname", "lastname", "email")}}
                            for k, v in self.users.items()]
                ident = params["userid"]
                self.users[ident] = {"enable": 1, "comment": "", "groups": [], "tokens": {}}
            elif ident not in self.users:
                raise Refuse(500, "no such user ('%s')" % ident)
            user = self.users[ident]
            if sub:
                name = sub.split("/", 1)[1]
                if method == "DELETE":
                    if user["tokens"].pop(name, None) is None:
                        raise Refuse(500, "no such token")
                    return None
                user["tokens"][name] = "secret-%d-%s" % (len(self.calls), name)
                return {"value": user["tokens"][name]}
            if method == "DELETE":
                del self.users[ident]
            elif method in ("POST", "PUT"):
                groups = [g for g in params.get("groups", ",".join(user["groups"])).split(",") if g]
                if any(g not in self.groups for g in groups):
                    raise Refuse(500, "no such group")
                user.update({k: v for k, v in params.items() if k != "userid"}, groups=groups, enable=int(params.get("enable", 1)))
            return dict(user, tokens={})
        table, idname, value = (self.roles, "roleid", "privs") if kind == "roles" else (self.groups, "groupid", "comment")
        if method == "GET":
            return [{idname: k, value: v} for k, v in table.items()]
        if method == "DELETE":
            del table[ident]
        else:
            table[ident or params[idname]] = params.get(value, "")
        return None

    def pool_call(self, method, params):
        pid = params.get("poolid")
        if method == "POST":
            self.pools[pid] = {"comment": params.get("comment", ""), "storage": set(), "network": set()}
        elif method == "DELETE":
            del self.pools[pid]
        elif method == "PUT":
            pool = self.pools[pid]
            if "comment" in params:
                pool["comment"] = params["comment"]
            for key in ("storage", "network"):
                items = {x for x in params.get(key, "").split(",") if x}
                pool[key] = pool[key] - items if params.get("delete") == "1" else pool[key] | items
            for v in params.get("vms", "").split(","):
                if v:
                    self.guests[int(v)]["pool"] = None if params.get("delete") == "1" else pid
        elif pid:
            members = [{"type": k, "id": "%s/%s" % (k, x), k: x} for k in ("storage", "network") for x in sorted(self.pools[pid][k])]
            members += [r for r in self.resources() if r.get("pool") == pid and r["type"] != "pool"]
            return [{"poolid": pid, "comment": self.pools[pid]["comment"], "members": members}]
        else:
            return [{"poolid": k, "comment": v["comment"]} for k, v in sorted(self.pools.items())]
        return None

    def guest_call(self, method, node, gtype, vmid, op, exists, params):
        if not exists:
            if method == "GET":
                return [r for r in self.resources() if r["type"] == gtype and r["node"] == node]
            if vmid in self.guests:
                raise Refuse(500, "VM %d already exists" % vmid)
            conf = {k: v for k, v in params.items() if k not in ("vmid", "pool", "start")}
            return self.task("qmcreate" if gtype == "qemu" else "vzcreate", node, vmid, lambda: self.guests.__setitem__(
                vmid, {"type": gtype, "node": node, "status": "stopped", "pool": params.get("pool"), "config": conf}))
        guest = self.guests.get(vmid)
        if not guest or guest["node"] != node or guest["type"] != gtype:
            raise Refuse(500, "Configuration file 'nodes/%s/%d.conf' does not exist" % (node, vmid))
        conf = guest["config"]
        if op in ("config", "pending") and method == "GET":
            return dict(conf, digest="0" * 40) if op == "config" else [{"key": k, "value": v} for k, v in conf.items()]
        if op == "config":
            for k in params.pop("delete", "").split(","):
                conf.pop(k, None)
            conf.update(params)
            return None
        if op == "status/current":
            return next(dict(r, cpus=r["maxcpu"], qmpstatus=r["status"]) for r in self.resources() if r.get("vmid") == vmid)
        if op == "snapshot" and method == "GET":
            return [{"name": "current", "description": "You are here!"}]
        if op == "migrate":
            known = {"target", "online", "with-local-disks", "targetstorage"} if gtype == "qemu" else {"target", "restart", "target-storage"}
            if set(params) - known:
                raise Refuse(400, "Parameter verification failed. (%s)" % ", ".join(sorted(set(params) - known)))
            return self.task("qmigrate" if gtype == "qemu" else "vzmigrate", node, vmid, lambda: guest.update(node=params["target"]))
        if op and op.startswith("status/"):
            action = op.split("/")[1]
            state = "running" if action in ("start", "reboot", "resume", "reset") else "stopped"
            return self.task("qm" + action, node, vmid, lambda: guest.update(status=state))
        if op == "clone":
            conf = dict(conf, name=params.get("name", "clone"))
            return self.task("qmclone", node, vmid, lambda: self.guests.__setitem__(
                int(params["newid"]), dict(guest, config=conf, status="stopped", pool=params.get("pool"))))
        if op is None and method == "DELETE":
            return self.task("qmdestroy", node, vmid, lambda: self.guests.pop(vmid))
        if method == "GET":
            return []
        raise Refuse(501, "not implemented: %s %s" % (method, op))


class FakePbs(FakePve):
    """Backup Server: datastore list, snapshots, status, verify."""

    def __init__(self, stores):
        super().__init__("pbs", ["localhost"])
        self.vault = stores
        self.users = {"backup@pbs": {"tokens": {"cloud": "pbs-secret"}}}

    def answer(self, method, path, params, user):
        if path == "/admin/datastore":
            return [{"store": s} for s in self.vault]
        if path == "/nodes/localhost/tasks":
            return [{"worker-type": "garbage_collection", "worker-id": "main", "starttime": 1, "endtime": 2, "status": "OK", "secret": "x"}]
        store, action = re.fullmatch(r"/admin/datastore/([^/]+)/(\w+)", path).groups()
        if action == "snapshots":
            return self.vault[store]
        return {"total": 100 * GiB, "used": 10 * GiB, "avail": 90 * GiB} if action == "status" else self.task(action, "localhost")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    host = None

    def log_message(self, *_args):
        return

    def handle_any(self):
        path, _, query = self.path.partition("?")
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if path in ("/", "/qrcode.min.js") or path.startswith(("/novnc/", "/xtermjs/")):
            page = "<html>PVE.UserName = ''; PVE.CSRFPreventionToken = '';</html>" if path == "/" else "/* %s */" % path
            return self.send(200, page.encode(), "text/html" if path == "/" else "text/javascript")
        # like pveproxy: decode the path once, collapse slashes; the task id keeps its encoding
        path = re.sub(r"/+", "/", re.sub(r"%(?!3A|2F)([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), path))
        path = re.sub(r"^/api2/(json|extjs)", "", path)
        params = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
        if "json" in self.headers.get("Content-Type", ""):
            params.update({k: str(v) for k, v in json.loads(raw or "{}").items()})
        else:
            params.update(urllib.parse.parse_qsl(raw, keep_blank_values=True))
        try:
            user = None if path == "/access/ticket" else self.host.authorize(self.headers.get("Authorization"), self.headers.get("Cookie"))
            self.host.calls.append((self.command, path, dict(params), user))
            data = self.host.answer(self.command, path, params, user)
        except Refuse as exc:
            return self.send(exc.status, json.dumps({"data": None, "message": str(exc)}).encode())
        return self.send(200, json.dumps({"data": data}).encode())

    def send(self, status, body, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = handle_any
