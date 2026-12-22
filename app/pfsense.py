"""pfSense firewalls: client of the REST API package (pfSense-pkg-RESTAPI, /api/v2).

pfSense identifies objects by their position in the configuration, so an id may belong to another
object as soon as someone adds, moves or deletes one. Every row therefore carries `rev`, a hash of
its content; a change is only sent if the object with this content is found again.
"""

import concurrent.futures
import hashlib
import json
import logging
import re
import secrets
import threading
import time
import urllib.parse

import pve
from common import ApiError, latin1, now

log = logging.getLogger("pve-cloud")

DEFAULT_PORT = 443
# areas whose changes only take effect when they are applied, in this order
APPLY = {"interfaces": "/interface/apply", "firewall": "/firewall/apply",
         "dhcp": "/services/dhcp_server/apply", "dns": "/services/dns_resolver/apply"}
ALIAS_USERS = (("Regel", "/firewall/rules"), ("Portweiterleitung", "/firewall/nat/port_forwards"), ("Alias", "/firewall/aliases"),
               ("Ausgehendes NAT", "/firewall/nat/outbound/mappings"), ("1:1-NAT", "/firewall/nat/one_to_one/mappings"),
               ("Statische Route", "/routing/static_routes"))
OVERVIEW = {"system": "/status/system", "gateways": "/status/gateways", "interfaces": "/status/interfaces",
            "services": "/status/services", "states": "/firewall/states/size"}


class Kind:
    """A type of object: `many` lists all of them, `one` creates, changes and deletes one."""

    def __init__(self, many, one=None, apply=None, fields="", identity=""):
        self.many = many
        self.one = one
        self.apply = apply  # group of APPLY that activates a change, None = active at once
        self.fields = tuple(fields.split())
        self.identity = tuple(identity.split())  # read-only fields that tell objects apart

    def rev(self, row):
        content = {k: row.get(k) for k in self.fields + self.identity}
        return hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()[:24]


KINDS = {
    "rules": Kind("/firewall/rules", "/firewall/rule", "firewall",
                  "type interface ipprotocol protocol icmptype source source_port destination destination_port descr "
                  "disabled log dscp tag statetype tcp_flags_any tcp_flags_out_of tcp_flags_set gateway sched dnpipe "
                  "pdnpipe defaultqueue ackqueue floating quick direction", "tracker associated_rule_id"),
    "forwards": Kind("/firewall/nat/port_forwards", "/firewall/nat/port_forward", "firewall",
                     "interface ipprotocol protocol source source_port destination destination_port target local_port "
                     "disabled nordr nosync descr natreflection associated_rule_id", "created_time"),
    "aliases": Kind("/firewall/aliases", "/firewall/alias", "firewall", "name type descr address detail"),
    "interfaces": Kind("/interfaces", "/interface", "interfaces",
                       "if descr enable typev4 ipaddr subnet gateway mtu blockpriv blockbogons"),
    "vlans": Kind("/interface/vlans", "/interface/vlan", None, "if tag pcp descr"),
    "dhcp": Kind("/services/dhcp_servers", "/services/dhcp_server", "dhcp",
                 "interface enable range_from range_to domain gateway dnsserver ntpserver defaultleasetime "
                 "maxleasetime denyunknown"),
    "mappings": Kind(None, "/services/dhcp_server/static_mapping", "dhcp",
                     "mac ipaddr cid hostname domain descr gateway dnsserver arp_table_static_entry"),
    "hosts": Kind("/services/dns_resolver/host_overrides", "/services/dns_resolver/host_override", "dns",
                  "host domain ip descr"),
    # only read
    "services": Kind("/status/services", fields="name description"),
    "leases": Kind("/status/dhcp_server/leases"),
    "groups": Kind("/interface/groups"),
    "ports": Kind("/interface/available_interfaces"),
    "gateways": Kind("/routing/gateways"),
    "schedules": Kind("/firewall/schedules"),
}


class Pfsense:
    """The registered firewalls; address and API key are kept in secrets.json (key "pfsense")."""

    def __init__(self, vault):
        self.vault = vault
        self._lock = threading.Lock()
        self._write_locks = {}
        self._denied = {}  # id -> rejected key; more attempts would get the appliance blocked by pfSense

    # ------------------------------------------------------------ inventory
    def entries(self):
        return self.vault.load().get("pfsense", {})

    def entry(self, fid):
        entry = self.entries().get(fid)
        if entry is None:
            raise ApiError(404, "Unbekannte pfSense")
        return dict(entry, id=fid)

    @staticmethod
    def public(fid, entry):
        return dict({k: entry.get(k) for k in ("name", "host", "port", "fingerprint", "version")}, id=fid)

    def list(self):
        return sorted((self.public(fid, e) for fid, e in self.entries().items()), key=lambda e: e["name"].casefold())

    def _update(self, fid, change):
        """change(firewalls, entry) modifies the stored data; entry is None for a new or removed one."""
        with self.vault.lock:
            data = self.vault.load()
            firewalls = data.setdefault("pfsense", {})
            change(firewalls, firewalls.get(fid))
            self.vault.save(data)

    def save(self, fid, body, actor):
        """Adds a firewall (fid None) or changes the given fields of one – only if it answers."""
        old = self.entry(fid) if fid else {}
        new = {k: body.get(k, old.get(k)) for k in ("name", "host", "port", "fingerprint")}
        host = str(new["host"] or "").strip().lower()
        try:
            port = int(new["port"] or DEFAULT_PORT)
        except (TypeError, ValueError):
            port = 0
        key = str(body.get("key") or "").strip() or old.get("key", "")
        name = str(new["name"] or "").strip() or host
        if not re.fullmatch(r"[a-z0-9.-]{1,253}|[0-9a-f:]{2,39}", host) or not 1 <= port <= 65535 or len(name) > 80:
            raise ApiError(400, "Ungültige Adresse, Port oder Anzeigename")
        if not re.fullmatch(r"[!-~]{16,256}", key):
            raise ApiError(400, "Bitte den vollständigen API-Schlüssel eingeben", {"key": "ungültig"})
        entry = {"name": name, "host": host, "port": port, "key": key,
                 "fingerprint": pve.normalize_fingerprint(new["fingerprint"])}
        entry["version"] = (self.call(entry, "GET", "/system/version") or {}).get("version")
        fid = fid or secrets.token_hex(6)

        def change(firewalls, current):
            if any((e["host"], e["port"]) == (host, port) for i, e in firewalls.items() if i != fid):
                raise ApiError(409, "Diese pfSense ist bereits eingetragen")
            if old and current is None:
                raise ApiError(404, "Unbekannte pfSense")
            firewalls[fid] = dict(current or {}, **entry)

        self._update(fid, change)
        self._denied.pop(fid, None)
        log.info("pfsense %s (%s) %s by %s", latin1(name), host, "changed" if old else "added", actor)
        return self.public(fid, entry)

    def remove(self, fid, actor):
        self.entry(fid)
        self._update(fid, lambda firewalls, _entry: firewalls.pop(fid, None))
        log.info("pfsense %s removed by %s", fid, actor)

    # ------------------------------------------------------------ API
    def call(self, entry, method, path, data=None, timeout=20):
        """Returns `data` of the answer. Writes send JSON, because pfSense checks the types of the values."""
        fid = entry.get("id")
        if fid and self._denied.get(fid) == entry["key"]:
            raise pve.PveError(401, "pfSense hat den API-Schlüssel abgelehnt – bitte unter „Verbindung bearbeiten“ einen gültigen hinterlegen")
        url, headers, raw = "/api/v2" + path, {"X-API-Key": entry["key"]}, None
        if method == "GET":
            url += "?" + urllib.parse.urlencode(data) if data else ""
        else:
            headers["Content-Type"] = "application/json"
            raw = json.dumps(data or {}).encode()
        status, reason, answer = pve.exchange(entry["host"], entry["port"], entry["fingerprint"], method, url, raw, headers, timeout)
        if status == 401:
            if fid:
                self._denied[fid] = entry["key"]
            raise pve.PveError(401, "pfSense hat den API-Schlüssel abgelehnt")
        if "response_id" not in answer:  # login page, nginx error …
            if status in (502, 504):
                raise pve.PveError(status, "pfSense antwortet nicht (%s)" % reason)
            raise pve.PveError(424, "Keine gültige Antwort der pfSense-REST-API auf %s (HTTP %d) – ist das Paket "
                                    "„pfSense-pkg-RESTAPI“ (Version 2) installiert und aktuell?" % (path, status))
        if status >= 400:
            message = "Dem API-Schlüssel fehlt eine Berechtigung" if status == 403 else "pfSense lehnt die Anfrage ab"
            raise pve.PveError(status, "%s: %s" % (message, answer.get("message") or reason))
        return answer.get("data")

    def overview(self, fid):
        """State of the firewall. Parts that the key must not read are missing and explained in `errors`."""
        entry = self.entry(fid)
        version = self.call(entry, "GET", "/system/version") or {}
        if version.get("version") != entry.get("version"):
            self._update(fid, lambda _all, stored: stored and stored.update(version=version.get("version")))
        res = {"version": version, "errors": {}}
        for part, value in self._parallel(entry, OVERVIEW).items():
            (res["errors"] if isinstance(value, pve.PveError) else res)[part] = value.message if isinstance(value, pve.PveError) else value
        return res

    def _parallel(self, entry, paths):
        """Answers (or PveError) of several reads by name."""
        def read(path):
            try:
                return self.call(entry, "GET", path)
            except pve.PveError as exc:
                return exc
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            return dict(zip(paths, pool.map(read, paths.values())))

    def pending(self, fid):
        """Areas with saved changes that are not active yet.

        pfSense reports the firewall incompletely (rules never, aliases and NAT even after they
        were applied), so the appliance remembers its own changes there.
        """
        entry = self.entry(fid)
        states = self._parallel(entry, {group: path for group, path in APPLY.items() if group != "firewall"})
        return [group for group in APPLY if (entry.get("pending") if group == "firewall" else
                                             isinstance(states[group], dict) and states[group].get("applied") is False)]

    # ------------------------------------------------------------ objects
    @staticmethod
    def kind(name, write=False):
        kind = KINDS.get(name)
        if kind is None or (write and not kind.one):
            raise ApiError(404, "Unbekannte pfSense-Funktion")
        return kind

    def _interface_name(self, entry):
        """pfSense names interfaces in rules by description, internal id or device – a setting of the package."""
        try:
            return (self.call(entry, "GET", "/system/restapi/settings") or {}).get("represent_interfaces_as") or "descr"
        except pve.PveError:  # not readable for this key: the default of the package
            return "descr"

    def _rows(self, entry, name):
        kind = KINDS[name]
        rows = self.call(entry, "GET", kind.many or KINDS["dhcp"].many) or []
        if name == "mappings":
            rows = [dict(row, parent_id=server["id"]) for server in rows for row in server.get("staticmap") or []]
        if kind.fields:
            keys = ("id", "parent_id") + kind.fields + kind.identity + (("enabled", "status") if name == "services" else ())
            rows = [dict({k: row[k] for k in keys if k in row}, rev=kind.rev(row)) for row in rows]
        if name == "interfaces":
            field = self._interface_name(entry)
            for row in rows:
                row["ref"] = row.get(field) or str(row["id"]).upper() if field != "id" else row["id"]
        return rows

    def rows(self, fid, name):
        self.kind(name)
        return self._rows(self.entry(fid), name)

    @staticmethod
    def _find(rows, ref):
        """The object the user saw: at its old position or – unambiguously – at a new one."""
        same = [row for row in rows if row["rev"] == ref.get("rev") and row.get("parent_id") == ref.get("parent_id")]
        hit = [row for row in same if row["id"] == ref.get("id")] or same
        if len(hit) != 1:
            raise ApiError(409, "Der Eintrag wurde inzwischen auf der pfSense geändert oder entfernt – bitte neu laden")
        return hit[0]

    @staticmethod
    def _peers(rows, row):
        """Rows among which the order matters: rules of one interface, floating rules, all NAT entries."""
        def group(r):
            return "floating" if r.get("floating") else isinstance(r.get("interface"), list) and r["interface"]
        return [r for r in rows if group(r) == group(row)]

    def _users(self, entry, name, row):
        """What still needs the object: the REST API deletes aliases and VLANs even while they are in use."""
        if name == "vlans":
            port = "%s.%s" % (row["if"], row["tag"])
            return ["Schnittstelle „%s“" % r["descr"] for r in self.call(entry, "GET", KINDS["interfaces"].many) or [] if r["if"] == port]
        users = []
        for label, path in ALIAS_USERS if name == "aliases" else ():
            for other in self.call(entry, "GET", path) or []:
                values = [other.get(k) for k in ("source", "destination", "source_port", "destination_port", "target", "local_port", "network")]
                values += other.get("address") or [] if label == "Alias" else []
                if row["name"] in [v.lstrip("!") for v in values if isinstance(v, str)]:
                    users.append("%s „%s“" % (label, other.get("name") or other.get("descr") or "Nr. %s" % other.get("id")))
        return users

    def _write_lock(self, fid):
        with self._lock:
            return self._write_locks.setdefault(fid, threading.RLock())

    def _set_pending(self, fid, pending):
        self._update(fid, lambda _all, stored: stored and stored.update(pending=pending))

    def write(self, fid, name, action, body, actor):
        """action: create, update, delete or move ("up"/"down"/"top"/"bottom" in body["move"])."""
        kind = self.kind(name, write=True)
        values = body.get("values") if isinstance(body.get("values"), dict) else {}
        values = {k: v for k, v in values.items() if k in kind.fields}
        with self._write_lock(fid):
            entry = self.entry(fid)
            if action == "create":
                if name == "mappings":
                    values["parent_id"] = str(body.get("parent_id") or "")
                if body.get("top") and name in ("rules", "forwards"):
                    peers = self._peers(self._rows(entry, name), values)
                    if peers:
                        values["placement"] = peers[0]["id"]
                method, data = "POST", values
            else:
                rows = self._rows(entry, name)
                row = self._find(rows, body)
                method, data = "PATCH", {k: row[k] for k in ("id", "parent_id") if k in row}
                if action == "delete":
                    method = "DELETE"
                elif action == "move":
                    peers = self._peers(rows, row)
                    pos = peers.index(row)
                    pos = {"up": pos - 1, "down": pos + 1, "top": 0, "bottom": len(peers) - 1}.get(body.get("move"), -1)
                    if name not in ("rules", "forwards") or not 0 <= pos < len(peers) or peers[pos] is row:
                        raise ApiError(400, "Der Eintrag lässt sich nicht weiter verschieben")
                    # removed at its old place first, so it takes over the place of its neighbour in both directions
                    data["placement"] = peers[pos]["id"]
                else:
                    changes = {k: v for k, v in values.items() if k not in row or v != row[k]}
                    if not changes:
                        return {"changed": False}
                    if name == "interfaces" and (re.match(r"(ppp|pppoe|pptp|l2tp)\d", str(row.get("if"))) or
                                                 row.get("typev4") == "none" and row.get("ipaddr") not in (None, "", "none")):
                        # the REST API does not know this type and would delete the dial-in data
                        raise ApiError(409, "Einwahlverbindungen (PPPoE, PPTP, L2TP) lassen sich nur direkt in pfSense bearbeiten")
                    data.update(changes)
                if action == "delete" or {"tag", "type"} & set(data):
                    users = self._users(entry, name, row)
                    if users:
                        raise ApiError(409, "Wird noch verwendet: " + ", ".join(users[:5]) + (" und weitere" if users[5:] else ""))
            self.call(entry, method, kind.one, data, timeout=60)
            # an interface takes its rules and NAT entries with it
            if kind.apply == "firewall" or (name, action) == ("interfaces", "delete"):
                self._set_pending(fid, True)
        log.info("pfsense %s: %s %s by %s", entry["host"], action, name, actor)
        return {"changed": True}

    def service(self, fid, body, actor):
        action = body.get("action")
        if action not in ("start", "stop", "restart"):
            raise ApiError(400, "Unbekannte Aktion")
        with self._write_lock(fid):
            entry = self.entry(fid)
            row = self._find(self._rows(entry, "services"), body)
            self.call(entry, "POST", "/status/service", {"id": row["id"], "name": row["name"], "action": action}, timeout=60)
        log.info("pfsense %s: %s service %s by %s", entry["host"], action, latin1(row["name"]), actor)
        return {"changed": True}

    def apply(self, fid, groups, actor):
        """Activates saved changes and checks that the firewall still answers afterwards."""
        if not isinstance(groups, list) or not groups or any(g not in tuple(APPLY) for g in groups):
            raise ApiError(400, "Unbekannter Bereich")
        with self._write_lock(fid):
            entry = self.entry(fid)
            for group in filter(groups.__contains__, APPLY):
                try:
                    self.call(entry, "POST", APPLY[group], {"async": False}, timeout=90)
                except pve.PveError as exc:
                    if exc.status not in (502, 504):
                        raise
                    log.warning("pfsense %s: connection lost while applying %s (%s)", entry["host"], group, exc.message)
                    self._wait_for(entry)
                if group == "firewall":
                    self._set_pending(fid, False)
            self._wait_for(entry)
        log.info("pfsense %s: applied %s by %s", entry["host"], ", ".join(groups), actor)
        return {"applied": True}

    def _wait_for(self, entry, attempts=4, pause=2.0):
        for attempt in range(attempts):
            try:
                self.call(entry, "GET", "/system/version", timeout=8)
                return
            except pve.PveError as exc:
                if exc.status not in (502, 504):
                    raise
                if attempt + 1 == attempts:
                    raise pve.PveError(504, "Die pfSense antwortet nach dem Anwenden nicht mehr. Bitte prüfen, ob die neuen "
                                            "Regeln oder Adressen den Zugriff der Appliance blockieren (%s)" % exc.message) from exc
                time.sleep(pause)
