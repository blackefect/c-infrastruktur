"""The running appliance against simulated hosts (called by run.py)."""

import http.client
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse

STATE = tempfile.mkdtemp()
os.environ.update(PVE_CLOUD_CONFIG=os.path.join(STATE, "none.json"), PVE_CLOUD_STATE_DIR=STATE,
                  PVE_CLOUD_CERT=os.path.join(STATE, "tls", "cert.pem"), PVE_CLOUD_KEY=os.path.join(STATE, "tls", "key.pem"))

import fakepfsense  # noqa: E402
import fakepve  # noqa: E402
import pfsense  # noqa: E402
import pve  # noqa: E402
import server  # noqa: E402

CTX = ssl._create_unverified_context()  # the self-signed certificate of the test server
server.TASK_POLL = 0.02


class Client:
    """A browser session: one kept connection, cookie, CSRF token."""

    def __init__(self, port):
        self.port, self.cookie, self.csrf = port, None, None
        self.conn = http.client.HTTPSConnection("127.0.0.1", port, context=CTX, timeout=20)

    def raw(self, method, path, body=None, headers=None, ctype="application/json"):
        headers = dict({"X-Requested-With": "pve-cloud", "Content-Type": ctype}, **(headers or {}))
        if self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf:
            headers.setdefault("CSRFPreventionToken", self.csrf)
        self.conn.request(method, path, body=body, headers=headers)
        resp = self.conn.getresponse()
        data = resp.read()
        if resp.getheader("Set-Cookie"):
            self.cookie = resp.getheader("Set-Cookie").split(";")[0]
        return resp, data

    def __call__(self, method, path, body=None, headers=None):
        """(status, data or error message)"""
        resp, data = self.raw(method, path, None if body is None else json.dumps(body), headers)
        obj = json.loads(data) if data else {}
        if path in ("/cloud/login", "/cloud/setup") and (obj.get("data") or {}).get("CSRFPreventionToken"):
            self.csrf = obj["data"]["CSRFPreventionToken"]
        return resp.status, obj.get("data") if resp.status < 400 else obj.get("message", "").strip()


def wait(cond, seconds=8):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def start():
    """(server, inventory) of a fresh appliance on a free port."""
    server.ensure_certificate(server.CFG["cert"], server.CFG["key"], [])
    server.Handler.tls = server.TLSManager(server.CFG["cert"], server.CFG["key"])
    sso, inv = server.build()
    server.ensure_setup_code(sso)
    srv = server.make_server("127.0.0.1", 0, server.Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv, inv


def add_host(client, fake, name):
    status, data = client("POST", "/cloud/connections", {
        "host": "127.0.0.1", "port": fake.port, "fingerprint": fake.fingerprint, "name": name,
        "auth": {"type": "password", "username": "root@pam", "password": "root-password"}})
    assert status == 200, data
    return data


def firewalls(check, admin, tenant):
    """The pfSense integration against a simulated firewall."""
    pf = fakepfsense.FakePfsense()
    form = {"name": "Rand", "host": "127.0.0.1", "port": pf.port, "fingerprint": pf.fingerprint, "key": pf.KEY}
    status, msg = admin("POST", "/cloud/pfsense", dict(form, key="f" * 32))
    check("pfsense wrong key", status == 409 and "API-Schlüssel" in msg and admin("GET", "/cloud/pfsense") == (200, []))
    check("pfsense pinned certificate", admin("POST", "/cloud/pfsense", dict(form, fingerprint="00" * 32))[0] == 495)
    check("pfsense invalid input", [admin("POST", "/cloud/pfsense", dict(form, **bad))[0] for bad in
                                    ({"host": "a/b"}, {"port": "x"}, {"port": 70000}, {"key": "kurz"}, {"key": "a\r\nX: 1" + "b" * 20})] == [400] * 5)
    status, row = admin("POST", "/cloud/pfsense", form)
    check("pfsense added", status == 200 and row["version"] == "2.8.1-RELEASE" and admin("POST", "/cloud/pfsense", form)[0] == 409)
    check("pfsense key stays on the server", pf.KEY not in json.dumps(admin("GET", "/cloud/pfsense")[1]) and "key" not in row)
    base = "/cloud/pfsense/" + row["id"]
    check("pfsense only for administrators", {tenant(*c)[0] for c in (
        ("GET", "/cloud/pfsense"), ("GET", base + "/rules"), ("POST", base + "/rules", {}), ("POST", base + "/apply", {"groups": ["firewall"]}),
        ("PUT", base, {}), ("DELETE", base))} == {403})
    check("pfsense unknown", {admin("GET", p)[0] for p in ("/cloud/pfsense/abc/rules", base + "/diagnostics", base + "/x")} == {404}
          and admin("POST", base + "/leases", {"values": {}})[0] == 404)

    def rows(name, key="descr"):
        return {r[key]: r for r in admin("GET", "%s/%s" % (base, name))[1]}

    def ref(row, **more):
        return dict({k: row[k] for k in ("id", "parent_id", "rev") if k in row}, **more)

    def order():
        return [r["descr"] for r in pf.rules]

    over = admin("GET", base + "/overview")[1]
    check("pfsense overview", admin("GET", base + "/pending")[1] == [] and over["errors"] == {} and over["states"]["currentstates"] == 1234 and len(over["gateways"]) == 2)
    pf.denied = {"/status/services", "/services/dhcp_server/apply"}
    over = admin("GET", base + "/overview")[1]
    check("pfsense partial rights", "Berechtigung" in over["errors"]["services"] and "services" not in over and over["system"])
    pf.denied = set()

    # rules: create, order, change, conflicts, apply
    values = {"type": "pass", "interface": ["LAN"], "ipprotocol": "inet", "protocol": "udp", "source": "LAN", "source_port": None, "destination": "any",
              "destination_port": "123", "descr": "Zeit", "disabled": False, "log": True}
    check("pfsense rule", admin("POST", base + "/rules", {"values": dict(values, apply=True, id=0, tracker=5), "top": True}) == (200, {"changed": True}))
    call = pf.calls[-1]
    check("pfsense sends only known fields", call[:2] == ("POST", "/firewall/rule") and not {"apply", "id", "tracker"} & set(call[2]) and call[2]["log"] is True)
    check("pfsense new rule on top", order() == ["Web", "Zeit", "Verwaltung", "LAN darf alles", "DNS sperren", "Quarantäne"])
    for move, expected in (("down", "Web,Verwaltung,Zeit,LAN darf alles,DNS sperren"), ("bottom", "Web,Verwaltung,LAN darf alles,DNS sperren,Zeit"),
                           ("up", "Web,Verwaltung,LAN darf alles,Zeit,DNS sperren"), ("top", "Web,Zeit,Verwaltung,LAN darf alles,DNS sperren")):
        status, _ = admin("PUT", base + "/rules", ref(rows("rules")["Zeit"], move=move))
        check("pfsense move " + move, status == 200 and order()[:5] == expected.split(","))
    check("pfsense move past the end", admin("PUT", base + "/rules", ref(rows("rules")["Zeit"], move="up"))[0] == 400
          and admin("PUT", base + "/rules", ref(rows("rules")["Web"], move="down"))[0] == 400)
    old = rows("rules")
    check("pfsense nothing to change", admin("PUT", base + "/rules", ref(old["Zeit"], values=values)) == (200, {"changed": False}))
    check("pfsense only changes are sent", admin("PUT", base + "/rules", ref(old["Zeit"], values=dict(values, disabled=True)))[0] == 200
          and pf.calls[-1][2] == {"id": old["Zeit"]["id"], "disabled": True})
    status, msg = admin("DELETE", base + "/rules", ref(old["Zeit"]))
    check("pfsense detects foreign changes", status == 409 and "neu laden" in msg and len(pf.rules) == 6)
    pf.rules.insert(0, dict(pf.rules[0], descr="Von anderer Hand", tracker=1))
    check("pfsense finds moved objects", admin("DELETE", base + "/rules", ref(old["DNS sperren"]))[0] == 200 and "DNS sperren" not in order())
    check("pfsense type errors are explained", "destination_port" in admin("POST", base + "/rules", {"values": dict(values, destination_port="abc")})[1])
    check("pfsense pending", admin("GET", base + "/pending")[1] == ["firewall"] and pf.live != pf.rules)
    check("pfsense applied", admin("POST", base + "/apply", {"groups": ["firewall"]})[0] == 200 and pf.live == pf.rules
          and pf.calls[-2][2] == {"async": False} and admin("GET", base + "/pending")[1] == [])
    check("pfsense apply checks the area", [admin("POST", base + "/apply", {"groups": g})[0] for g in ([], ["x"], "firewall", [{}], None)] == [400] * 5)

    # NAT and aliases
    nat = {"interface": "WAN", "ipprotocol": "inet", "protocol": "tcp", "source": "any", "destination": "WAN:ip", "destination_port": "8443",
           "target": "10.0.0.50", "local_port": "443", "descr": "Shop", "associated_rule_id": "new"}
    check("pfsense forward", admin("POST", base + "/forwards", {"values": nat})[0] == 200 and pf.rules[-1]["destination"] == "10.0.0.50")
    check("pfsense forward order", admin("POST", base + "/forwards", {"values": dict(nat, interface="LAN", descr="Oben", associated_rule_id=""), "top": True})[0] == 200
          and admin("PUT", base + "/forwards", ref(rows("forwards")["Shop"], move="up"))[0] == 200 and [f["descr"] for f in pf.forwards] == ["Shop", "Oben"])
    check("pfsense forward changed", admin("PUT", base + "/forwards", ref(rows("forwards")["Shop"], values={"target": "10.0.0.51"}))[0] == 200
          and pf.rules[-1]["destination"] == "10.0.0.51")
    row = rows("forwards")["Shop"]
    check("pfsense forward removed with its rule", admin("DELETE", base + "/forwards", ref(row))[0] == 200 and pf.rules[-1]["associated_rule_id"] is None)
    alias = rows("aliases", "name")["webserver"]
    check("pfsense alias changed", admin("PUT", base + "/aliases", ref(alias, values={"address": ["10.0.0.50"], "detail": ["eins"]}))[0] == 200
          and pf.aliases[0]["address"] == ["10.0.0.50"])
    status, msg = admin("DELETE", base + "/aliases", ref(rows("aliases", "name")["webserver"]))
    check("pfsense alias in use", status == 409 and "Regel „Web“" in msg and len(pf.aliases) == 2)
    check("pfsense alias", admin("POST", base + "/aliases", {"values": {"name": "alle", "type": "host", "address": ["webserver"]}})[0] == 200)
    pf.outbound = [{"id": 0, "source": "!alle", "descr": "Server"}]
    check("pfsense alias in use elsewhere", "Ausgehendes NAT „Server“" in admin("DELETE", base + "/aliases", ref(rows("aliases", "name")["alle"]))[1]
          and admin("PUT", base + "/aliases", ref(rows("aliases", "name")["webserver"], values={"type": "port"}))[0] == 409)
    pf.outbound = []
    check("pfsense alias removed", admin("DELETE", base + "/aliases", ref(rows("aliases", "name")["alle"]))[0] == 200 and len(pf.aliases) == 2)

    # interfaces, DHCP, DNS
    check("pfsense vlan and interface", admin("POST", base + "/vlans", {"values": {"if": "em1", "tag": 30, "descr": "Gäste"}})[0] == 200
          and admin("POST", base + "/interfaces", {"values": {"if": "em1.30", "descr": "GAESTE", "enable": True, "typev4": "static", "ipaddr": "10.30.0.1", "subnet": 24}})[0] == 200)
    wan = dict(pf.interfaces["wan"])
    for dial in ({"typev4": "none", "ipaddr": "pppoe"}, {"if": "pppoe0", "typev4": "none", "ipaddr": None}):
        pf.interfaces["wan"].update(dial)
        check("pfsense keeps dial-in data", admin("PUT", base + "/interfaces", ref(rows("interfaces", "id")["wan"], values={"mtu": 1492}))[0] == 409)
    pf.interfaces["wan"] = wan
    check("pfsense interface changed", admin("PUT", base + "/interfaces", ref(rows("interfaces", "id")["wan"], values={"typev4": "dhcp", "ipaddr": "dhcp"}))[0] == 200
          and pf.interfaces["wan"]["ipaddr"] == "dhcp" and pf.interfaces["wan"]["subnet"] is None)
    vlan = rows("vlans")["Gäste"]
    check("pfsense vlan in use", admin("DELETE", base + "/vlans", ref(vlan)) == (409, "Wird noch verwendet: Schnittstelle „GAESTE“")
          and admin("PUT", base + "/vlans", ref(vlan, values={"tag": 31}))[0] == 409 and admin("PUT", base + "/vlans", ref(vlan, values={"descr": "Gäste"}))[0] == 200)
    check("pfsense interface names", {r["id"]: r["ref"] for r in admin("GET", base + "/interfaces")[1]} == {"wan": "WAN", "lan": "LAN", "opt1": "KUNDEN", "opt2": "GAESTE"})
    pf.represent = "id"
    check("pfsense interface ids", {r["ref"] for r in admin("GET", base + "/interfaces")[1]} == {"wan", "lan", "opt1", "opt2"})
    pf.represent = "descr"
    dhcp = {"interface": "GAESTE", "enable": True, "range_from": "10.30.0.100", "range_to": "10.30.0.200"}
    check("pfsense dhcp server", admin("POST", base + "/dhcp", {"values": dhcp})[0] == 200 and "staticmap" not in rows("dhcp", "id")["opt2"])
    for parent, last in (("lan", 21), ("lan", 20), ("opt2", 20)):
        values = {"mac": "bc:24:11:00:00:%02x" % (last + (parent == "opt2")), "ipaddr": "10.0.0.%d" % last, "hostname": "vm%d" % last}
        status, _ = admin("POST", base + "/mappings", {"parent_id": parent, "values": values})
        check("pfsense reservation %s %d" % (parent, last), status == 200)
    maps = [m for m in admin("GET", base + "/mappings")[1] if m["hostname"] == "vm20"]
    check("pfsense reservations keep their server", sorted(m["parent_id"] for m in maps) == ["lan", "opt2"]
          and admin("DELETE", base + "/mappings", ref(next(m for m in maps if m["parent_id"] == "opt2")))[0] == 200
          and [len(pf.dhcp[i]["staticmap"]) for i in ("lan", "opt2")] == [2, 0])
    check("pfsense reservation of unknown server", admin("POST", base + "/mappings", {"parent_id": "opt9", "values": {"mac": "x"}})[0] == 404)
    check("pfsense dns", admin("POST", base + "/hosts", {"values": {"host": "shop", "domain": "intern.test", "ip": ["10.0.0.50"]}})[0] == 200)
    check("pfsense pending areas", admin("GET", base + "/pending")[1] == ["interfaces", "firewall", "dhcp", "dns"])
    pf.applied.clear()
    check("pfsense apply everything in order", admin("POST", base + "/apply", {"groups": ["dns", "dhcp", "firewall", "interfaces"]})[0] == 200
          and pf.applied == ["/interface/apply", "/firewall/apply", "/services/dhcp_server/apply", "/services/dns_resolver/apply"]
          and admin("GET", base + "/pending")[1] == [])
    check("pfsense interface removed", admin("DELETE", base + "/interfaces", ref(rows("interfaces")["GAESTE"]))[0] == 200
          and admin("DELETE", base + "/interfaces", ref(rows("interfaces")["WAN"]))[0] == 400
          and admin("GET", base + "/pending")[1] == ["firewall"])

    # services: two of them share the name
    office = rows("services", "description")["OpenVPN server: Notfall"]
    check("pfsense service", admin("POST", base + "/services", ref(office, action="start"))[0] == 200 and pf.actions == [("OpenVPN server: Notfall", "start")])
    check("pfsense service action", admin("POST", base + "/services", ref(office, action="kill"))[0] == 400)

    # a rejected key is not tried again and again (pfSense would block the address)
    pf.KEY = "e" * 32
    denied = [admin("GET", base + "/rules")[0] for _ in range(3)]
    check("pfsense rejected key", denied == [409] * 3 and sum(c[0] == "DENIED" for c in pf.calls) == 2 and admin("GET", "/cloud/account")[0] == 200)
    check("pfsense new key", admin("PUT", base, {"key": pf.KEY, "name": "Neu"})[1]["name"] == "Neu" and admin("GET", base + "/rules")[0] == 200)
    check("pfsense keeps the key", admin("PUT", base, {"name": "Rand 2"})[0] == 200 and admin("GET", base + "/pending")[1] == ["firewall"])

    # the firewall locks the appliance out
    entries = pfsense.Pfsense(server.Handler.inv.secrets)
    pf.stop()
    try:
        entries._wait_for(entries.entry(base.rsplit("/", 1)[1]), attempts=2, pause=0.01)
        status = None
    except pve.PveError as exc:
        status = exc.status
    check("pfsense unreachable", status == 504 and admin("GET", base + "/rules")[0] == 502)
    return base


def run(check):
    server.logging.disable(server.logging.CRITICAL)
    srv, inv = start()
    port = srv.server_address[1]
    admin = Client(port)

    # ---- first start
    check("setup needs the code", admin("POST", "/cloud/setup", {"code": "x", "password": "Admin-Pass-1"})[0] == 403)
    with open(os.path.join(STATE, "setup-code")) as fh:
        code = fh.read().strip()
    status, _ = admin("POST", "/cloud/setup", {"code": code, "username": "admin", "password": "Admin-Pass-1", "firstname": "Ada"})
    check("setup", status == 200 and admin.csrf)
    check("setup complete", admin("POST", "/cloud/setup/complete", {"brand": "Test Cloud"})[0] == 200)
    check("brand used for TOTP at once", inv.sso.issuer == "Test Cloud")
    check("static page", admin.raw("GET", "/")[0].status == 200 and admin.raw("GET", "/assets/js/main.js")[0].status == 200)
    check("no path traversal", admin.raw("GET", "/..%2f..%2fserver.py")[0].status == 404)

    # ---- hosts
    px1, px2 = fakepve.FakePve("alpha", ["a1", "a2"], cluster=True), fakepve.FakePve("beta", ["b1"])
    px1.add_guest(100, "a1")
    px1.add_guest(101, "a1", "lxc")
    px1.add_guest(102, "a1", status="stopped")
    px2.add_guest(100, "b1", pool=None)
    status, probe = admin("POST", "/cloud/connections/probe", {"host": "127.0.0.1", "port": px1.port})
    check("probe", status == 200 and probe["fingerprint"] == px1.fingerprint and "127.0.0.1" in probe["san"])
    check("bad fingerprint", admin("POST", "/cloud/connections", {"host": "127.0.0.1", "port": px1.port, "fingerprint": "00"})[0] == 400)
    status, msg = admin("POST", "/cloud/connections", {"host": "127.0.0.1", "port": px1.port, "fingerprint": "00" * 32,
                                                     "auth": {"type": "password", "password": "root-password"}})
    check("pinned certificate", status == 495 and "geändert" in msg)
    check("wrong password of a host does not look like the end of the session", admin("POST", "/cloud/connections", {
        "host": "127.0.0.1", "port": px1.port, "fingerprint": px1.fingerprint, "name": "alpha",
        "auth": {"type": "password", "username": "root@pam", "password": "wrong"}})[0] == 400)
    add_host(admin, px1, "alpha")
    add_host(admin, px2, "beta")
    conns = admin("GET", "/cloud/connections")[1]
    check("connections", [(c["id"], c["ok"], c["guests"]) for c in conns] == [("alpha", True, 3), ("beta", True, 1)])
    check("sync ok", all(c["sync"]["ok"] for c in conns))
    check("users mirrored", px1.users["admin@pvecloud"]["groups"] == ["sso-administratoren"] and "sso" in px2.users["admin@pvecloud"]["tokens"])
    check("service account marked", inv.instance_id in px1.users["appliance@pvecloud"]["comment"])
    px1.users["appliance@pvecloud"]["comment"] = "old"
    check("mark repaired", admin("POST", "/cloud/connections/alpha/sync")[0] == 200 and inv.instance_id in px1.users["appliance@pvecloud"]["comment"])
    same = server.inventory_mod.Inventory(STATE, inv.sso)
    check("appliance id survives a restart", same.instance_id == inv.instance_id)

    # ---- gateway
    res = admin("GET", "/api2/json/cluster/resources")[1]
    check("aggregated resources", {r["id"] for r in res if r.get("vmid") == 100} == {"alpha:qemu/100", "beta:qemu/100"})
    check("own token used", px1.calls[-1][3] == "admin@pvecloud")
    check("node routing", admin("GET", "/api2/json/nodes/b1/qemu/100/config")[1]["name"] == "g100" and px2.calls[-1][1] == "/nodes/b1/qemu/100/config")
    check("unknown node", admin("GET", "/api2/json/nodes/zz/status")[0] == 404)
    check("nextid per host", admin("GET", "/api2/json/cluster/nextid?node=b1")[1] == "101" and admin("GET", "/api2/json/cluster/nextid?node=a2")[1] == "103")
    check("nextid taken", admin("GET", "/api2/json/cluster/nextid?node=a1&vmid=100") == (400, "VM 100 ist auf dieser Verbindung bereits vergeben"))
    check("nextid free", admin("GET", "/api2/json/cluster/nextid?node=b1&vmid=555") == (200, "555"))
    check("nextid needs a host", admin("GET", "/api2/json/cluster/nextid")[0] == 400)
    for path in ("/access/users", "//access/users", "/%61ccess/users"):
        check("host users hidden " + path, admin("GET", "/api2/json" + path)[0] == 403)
    check("csrf required", admin("POST", "/api2/json/nodes/a1/qemu/102/status/start", headers={"CSRFPreventionToken": "x"})[0] == 401)
    check("foreign origin", admin("POST", "/cloud/connections/alpha/sync", headers={"Origin": "https://evil.example"})[0] == 403)
    token = px1.users["admin@pvecloud"]["tokens"]
    token["sso"] = "revoked"
    check("revoked token renewed", admin("GET", "/api2/json/nodes/a1/status")[0] == 200 and token["sso"] != "revoked")
    check("console page", b"admin@pvecloud!sso" in admin.raw("GET", "/console?console=kvm&novnc=1&vmid=100&node=a1")[1])
    check("console files", admin.raw("GET", "/novnc/app.js")[1] == b"/* /novnc/app.js */")

    # ---- an unread request body must not become the next request
    visitor = Client(port)
    for method, path in (("POST", "/api2/json/nodes/a1/qemu"), ("PUT", "/cloud/account"), ("POST", "/cloud/none"), ("POST", "/index.html")):
        resp, _ = visitor.raw(method, path, "GET /cloud/x HTTP/1.1\r\n\r\n" * 50)
        check("body drained %s" % path, resp.status in (401, 404, 405) and visitor.raw("GET", "/cloud/config.json")[0].status == 200)

    # ---- network labels: HEAD only reads
    labels = {"a1": {"vmbr0": "LAN"}}
    check("labels", admin("PUT", "/cloud/network-labels", {"labels": labels}) == (200, labels))
    check("HEAD does not write", admin.raw("HEAD", "/cloud/network-labels")[0].status == 200 and admin("GET", "/cloud/network-labels")[1] == labels)

    # ---- folders
    prefs = {"folders": ["Prod", "Prod/Web 01"], "assignments": {"alpha:qemu/100": "Prod/Web 01"}}
    check("folders", admin("PUT", "/cloud/instance-folders", prefs)[1] == prefs and admin("GET", "/cloud/instance-folders")[1] == prefs)
    check("folder without parent", admin("PUT", "/cloud/instance-folders", {"folders": ["x/y"], "assignments": {}})[0] == 400)
    check("unknown folder", admin("PUT", "/cloud/instance-folders", {"folders": [], "assignments": {"alpha:qemu/1": "z"}})[0] == 400)

    # ---- migration
    def migrate(**kw):
        return admin("POST", "/cloud/migrate", kw)
    status, data = migrate(node="a1", target="a2", type="lxc", vmid=101, online=1, target_storage="local-lvm")
    check("container migration with storage", status == 200 and px1.guests[101]["node"] == "a2"
          and px1.calls[-1][2] == {"target": "a2", "restart": "1", "target-storage": "local-lvm"})
    status, data = migrate(node="a1", target="a2", type="qemu", vmid=100, online=1, with_local_disks=1, target_storage="local-lvm")
    check("vm migration with storage", status == 200 and px1.calls[-1][2] == {
        "target": "a2", "online": "1", "with-local-disks": "1", "targetstorage": "local-lvm"})
    check("cross migration needs storage", migrate(node="a2", target="b1", type="qemu", vmid=100)[0] == 400)
    check("cross migration id taken", migrate(node="a2", target="b1", type="qemu", vmid=100, target_storage="local-lvm")[0] == 409)

    # ---- maintenance: drains the host, blocks new guests
    inv.refresh_all()
    px1.next_status = ["OK", "migration aborted"]
    status, rec = admin("POST", "/cloud/maintenance/a2", {"target": "a1"})
    check("drain started", status == 200 and rec["state"] == "draining" and rec["total"] == 2)

    def drained():
        return admin("GET", "/cloud/maintenance/a2")[1]
    check("drain finished", wait(lambda: drained()["state"] != "draining"))
    rec = drained()
    check("drain result", rec["state"] == "error" and rec["completed"] == 1 and rec["errors"][0]["message"] == "migration aborted")
    form = "application/x-www-form-urlencoded"
    for path in ("/nodes/a2/qemu", "/nodes/a2//qemu", "/nodes/a2/%71emu", "/nodes/a1/qemu/102/clone"):
        resp, _ = admin.raw("POST", "/api2/json" + path, "vmid=300&newid=300&target=a2", ctype=form)
        check("maintenance refuses " + path, resp.status == 409 and 300 not in px1.guests)
    check("not suggested", all(n["node"] != "a2" for n in admin("GET", "/cloud/placement")[1]))
    check("maintenance ended", admin("DELETE", "/cloud/maintenance/a2")[1] == {"state": "normal"})
    server.Handler.settings.update(maintenance={"a2": {"state": "draining", "job": "lost"}})
    check("lost drain can be ended", admin("DELETE", "/cloud/maintenance/a2")[0] == 200 and drained() == {"state": "normal"})

    # ---- tenants: limits count per connection, VMIDs may repeat
    inv.refresh_all()
    spec = {"id": "kunde", "name": "Kunde", "limits": {"instances": 2, "cpu": 4}, "connections": ["alpha", "beta"],
            "storages": ["alpha/local-lvm", "beta/local-lvm"]}
    status, data = admin("POST", "/cloud/tenants", spec)
    check("tenant created", status == 200 and set(px1.pools) == {"kunde"} == set(px2.pools) and "local-lvm" in px1.pools["kunde"]["storage"])
    check("tenant twice", admin("POST", "/cloud/tenants", spec)[0] == 409)
    check("tenant unknown", admin("PUT", "/cloud/tenants/none", spec)[0] == 404 and admin("POST", "/cloud/tenants/kunde", spec)[0] == 405)
    check("tenant user", admin("POST", "/cloud/sso/users", {"userid": "eva", "password": "Eva-Pass-123", "groups": ["kunde-admins"]})[0] == 200)
    eva = Client(port)
    check("tenant login", eva("POST", "/cloud/login", {"username": "eva", "password": "Eva-Pass-123"})[0] == 200)

    def create(node, vmid, path="/nodes/%s/qemu", **params):
        resp, raw = eva.raw("POST", "/api2/json" + path % node, urllib.parse.urlencode(dict(params, vmid=vmid)), ctype=form)
        inv.refresh_all()
        return resp.status, json.loads(raw).get("message", "").strip()
    check("tenant vm in own pool", create("a1", 200, cores=1)[0] == 200 and px1.guests[200]["pool"] == "kunde")
    check("cpu limit", create("a1", 201, cores=4) == (403, "Limit des Mandanten „Kunde“ überschritten: vCPU 5 von max. 4"))
    check("same id on another host counts too", create("b1", 200, cores=4)[0] == 403)
    check("encoded path is limited too", create("b1", 200, "/nodes/%s/%%71emu", cores=4)[0] == 403 and create("b1", 200, "/nodes/%s//qemu", cores=4)[0] == 403)
    check("second vm", create("b1", 200, cores=2)[0] == 200 and px2.guests[200]["pool"] == "kunde")
    check("instance limit", "Instanzen 3 von max. 2" in create("b1", 201)[1])
    usage = next(t for t in eva("GET", "/cloud/tenants")[1]["tenants"] if t["id"] == "kunde")["usage"]
    check("usage of both hosts", usage["instances"] == 2 and usage["cpu"] == 3)
    resp, _ = eva.raw("PUT", "/api2/json/nodes/b1/qemu/200/config", "cores=4", ctype=form)
    check("growth limited on the right guest", resp.status == 403 and px2.guests[200]["config"]["cores"] == "2")
    resp, _ = eva.raw("PUT", "/api2/json/nodes/b1/qemu/200/config", "cores=3", ctype=form)
    check("growth within limit", resp.status == 200 and px2.guests[200]["config"]["cores"] == "3")
    check("tenant delete refused", admin("DELETE", "/cloud/tenants/kunde")[0] == 409)

    # ---- tenant administrators cannot take over accounts with permissions of their own
    check("own colleague", eva("POST", "/cloud/sso/users", {"userid": "max", "password": "Max-Pass-123", "groups": ["kunde-members"]})[0] == 200)
    check("foreign group refused", eva("POST", "/cloud/sso/users", {"userid": "moe", "groups": ["administratoren"]})[0] == 403)
    check("password of colleague", eva("POST", "/cloud/sso/users/max/password", {"password": "Neu-Pass-123"})[0] == 200)
    check("acl", admin("PUT", "/cloud/sso/acl", {"path": "/", "users": "max", "roles": "Administrator", "propagate": False})[0] == 200)
    entry = next(e for e in admin("GET", "/cloud/sso/acl")[1] if e["ugid"] == "user:max")
    check("propagate false", entry["propagate"] is False)
    check("no takeover", eva("POST", "/cloud/sso/users/max/password", {"password": "Neu-Pass-456"})[0] == 403)
    check("no self lockout", admin("PUT", "/cloud/sso/users/admin", {"enable": False})[0] == 400)
    check("permission objects", {"/c/alpha/vms/100", "/c/beta/storage/local", "/pool/kunde", "/c/alpha/nodes/a1"}
          <= {o["path"] for o in admin("GET", "/cloud/sso/objects")[1]})

    # ---- Proxmox Backup Server
    snap = {"backup-type": "vm", "backup-id": "100", "backup-time": 1700000000, "size": 5}
    pbs = fakepve.FakePbs({"main": [dict(snap, owner="hidden")]})
    form = {"host": "127.0.0.1", "port": pbs.port, "token": "backup@pbs!cloud", "secret": "pbs-secret", "fingerprint": pbs.fingerprint}
    check("pbs wrong secret", admin("POST", "/cloud/pbs", dict(form, secret="nope"))[0] == 409)
    check("pbs added", admin("POST", "/cloud/pbs", form) == (200, {"added": True}) and admin("POST", "/cloud/pbs", form)[0] == 409)
    row = admin("GET", "/cloud/pbs")[1][0]
    check("pbs list has no secret", row["stores"] == ["main"] and not {"token", "secret"} & set(row))
    base = "/cloud/pbs/" + row["id"]
    snaps = admin("GET", base + "/snapshots?store=main")[1]
    check("pbs snapshots", snaps[0]["backup-id"] == "100" and "owner" not in snaps[0])
    check("pbs unknown store", admin("GET", base + "/snapshots?store=other")[0] == 400)
    check("pbs status", admin("GET", base + "/status?store=main")[1]["used"] > 0 and len(admin("GET", base + "/tasks")[1]) == 1)
    check("pbs verify", admin("POST", base + "/verify", {"store": "main", "snapshot": snap})[1]["upid"].startswith("UPID:")
          and pbs.calls[-1][2]["backup-id"] == "100")
    check("pbs gc", admin("POST", base + "/gc", {"store": "main"})[0] == 200)
    check("pbs attach", admin("POST", base + "/attach", {"connection": "beta", "datastore": "main", "storage": "pbs1"})[0] == 200
          and px2.storages[-1]["storage"] == "pbs1" and "namespace" not in px2.calls[-1][2])
    check("pbs only for administrators", eva("GET", "/cloud/pbs")[0] == 403)
    check("pbs removed", admin("DELETE", base)[0] == 200 and admin("GET", "/cloud/pbs")[1] == [])

    # ---- lost answers are not repeated on another endpoint
    status = None
    try:
        pve.request("127.0.0.1", px1.port, px1.fingerprint, "POST", "/nodes/a1/qemu", {}, auth="bad", timeout=0.0001)
    except pve.PveError as exc:
        status = exc.status
    check("unreachable", status in (502, 504))

    pfsense_base = firewalls(check, admin, eva)

    # ---- backup of the configuration, removal of a host
    status, data = admin("POST", "/cloud/appliance/export", {"password": "Admin-Pass-1", "passphrase": "geheimes-kennwort"})
    files = server.appliance_mod.read_backup(server.base64.b64decode(data["data"]), "geheimes-kennwort")[1] if status == 200 else {}
    check("backup is complete", set(files) >= {"instance.key", "secrets.json", "connections.json", "tenants.json", "instance-folders.json"})
    check("backup contains pfsense", len(json.loads(files["secrets.json"]).get("pfsense", {})) == 1)
    check("pfsense removed", admin("DELETE", pfsense_base)[0] == 200 and admin("GET", "/cloud/pfsense")[1] == [] and admin("DELETE", pfsense_base)[0] == 404)
    check("export needs the password", admin("POST", "/cloud/appliance/export", {"password": "x", "passphrase": "geheimes-kennwort"})[0] == 403)
    log = admin("DELETE", "/cloud/connections/beta")[1]["log"]
    check("host removed cleanly", log[-1] == "Dienstkonto appliance@pvecloud entfernt" and set(px2.users) == {"root@pam"}
          and "beta" not in json.loads(open(os.path.join(STATE, "secrets.json")).read())["connections"])
    check("logout", admin("POST", "/cloud/logout")[0] == 200 and admin("GET", "/cloud/account")[0] == 401)

    srv.shutdown()
    for fake in (px1, px2, pbs):
        fake.stop()


if __name__ == "__main__":
    sys.exit("start with: python3 -I tests/run.py")
