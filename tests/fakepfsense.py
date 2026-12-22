"""A tiny in-memory pfSense with the REST API package (/api/v2) for the tests.

It copies the traits of the real package that matter for a client: strict types of the values,
fields that depend on others, positional ids, sorted lists, and changes that only take effect
when they are applied – including that rules never count as pending.
"""

import copy
import ipaddress
import json
import time

import fakepve
from fakepve import Refuse

TCP = {"protocol": ("tcp", "udp", "tcp/udp")}
ICMP = {"protocol": ("icmp",)}


class F:
    """Field: type, r(equired), n(ull allowed), e(mpty allowed), f(ixed after creation), l(ist)"""

    def __init__(self, kind, flags="", default=None, choices=None, when=None):
        self.kind, self.flags, self.default, self.choices, self.when = kind, flags, default, choices, when

    def check(self, name, obj, old):
        value = obj.get(name)
        if self.when and any(obj.get(k) not in v for k, v in self.when.items()):
            obj[name] = None
            return
        if "r" in self.flags and value is None:
            raise Refuse(400, "Field `%s` is required." % name)
        if "f" in self.flags and old is not None and value != old.get(name):
            raise Refuse(400, "Field `%s` is not editable but the requested value differs." % name)
        if value is None and "n" in self.flags:
            return
        if value in ("", []) and value is not False:
            if "e" in self.flags:
                return
            raise Refuse(400, "Field `%s` cannot be empty." % name)
        if ("l" in self.flags) != isinstance(value, list):
            raise Refuse(400, "Field `%s` must %sbe an array." % (name, "" if "l" in self.flags else "not "))
        for v in value if isinstance(value, list) else [value]:
            if type(v) is not self.kind:
                raise Refuse(400, "Field `%s` must be of type `%s`" % (name, self.kind.__name__))
            if self.choices and v not in self.choices:
                raise Refuse(400, "Field `%s` must be one of %s" % (name, list(self.choices)))


FAMILY = ("inet", "inet6", "inet46")
RULE = {
    "type": F(str, "r", choices=("pass", "block", "reject")), "interface": F(str, "rl"), "ipprotocol": F(str, "r", choices=FAMILY),
    "protocol": F(str, "n", choices=("tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "pim", "ospf", "carp", "pfsync")),
    "icmptype": F(str, "l", ["any"], when=ICMP), "source": F(str, "r"), "source_port": F(str, "n", when=TCP),
    "destination": F(str, "r"), "destination_port": F(str, "n", when=TCP), "descr": F(str, "e", ""), "disabled": F(bool, "", False),
    "log": F(bool, "", False), "dscp": F(str, "ne"), "tag": F(str, "e", ""), "tcp_flags_any": F(bool, "", False),
    "statetype": F(str, "", "keep state", ("keep state", "sloppy state", "synproxy state", "none")),
    "gateway": F(str, "n"), "sched": F(str, "n"), "floating": F(bool, "f", False), "quick": F(bool, "", False, when={"floating": (True,)}),
    "direction": F(str, "", "any", ("any", "in", "out"), {"floating": (True,)}), "tracker": F(int, ""), "associated_rule_id": F(str, "n"),
}
FORWARD = {
    "interface": F(str, "r"), "ipprotocol": F(str, "", "inet", FAMILY),
    "protocol": F(str, "r", choices=("any", "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "pim", "ospf")),
    "source": F(str, "r"), "source_port": F(str, "n", when=TCP), "destination": F(str, "r"), "destination_port": F(str, "n", when=TCP),
    "target": F(str, "r"), "local_port": F(str, "r", when=TCP), "disabled": F(bool, "", False), "nordr": F(bool, "", False),
    "nosync": F(bool, "", False), "descr": F(str, "e", ""), "natreflection": F(str, "n", choices=("enable", "disable", "purenat")),
    "associated_rule_id": F(str, "e", ""), "created_time": F(int, ""),
}
ALIAS = {"name": F(str, "rf"), "type": F(str, "r", choices=("host", "network", "port")), "descr": F(str, "e", ""),
         "address": F(str, "le", []), "detail": F(str, "le", [])}
STATIC, DYNAMIC = {"typev4": ("static",)}, {"typev4": ("static", "dhcp")}
INTERFACE = {"if": F(str, "r"), "descr": F(str, "r"), "enable": F(bool, "", False), "typev4": F(str, "r", choices=("static", "dhcp", "none")),
             "ipaddr": F(str, "r", when=DYNAMIC), "subnet": F(int, "r", when=STATIC), "gateway": F(str, "n", when=STATIC),
             "mtu": F(int, "n"), "blockpriv": F(bool, "", False), "blockbogons": F(bool, "", False)}
VLAN = {"if": F(str, "rf"), "tag": F(int, "r"), "pcp": F(int, "n"), "descr": F(str, "e", "")}
IPS = F(str, "le", [])
DHCP = {"interface": F(str, "r"), "enable": F(bool, "", False), "range_from": F(str, "e", ""), "range_to": F(str, "e", ""), "domain": F(str, "e", ""),
        "gateway": F(str, "e", ""), "dnsserver": IPS, "ntpserver": IPS, "defaultleasetime": F(int, "n", 7200),
        "maxleasetime": F(int, "n", 86400), "denyunknown": F(str, "ne", None, ("enabled", "class"))}
MAPPING = {"mac": F(str, "r"), "ipaddr": F(str, "ne"), "cid": F(str, "ne"), "hostname": F(str, "ne"), "domain": F(str, "e", ""),
           "descr": F(str, "e", ""), "gateway": F(str, "e", ""), "dnsserver": IPS, "arp_table_static_entry": F(bool, "", False)}
HOST = {"host": F(str, "re"), "domain": F(str, "r"), "ip": F(str, "rl"), "descr": F(str, "e", "")}

# path -> (attribute, fields, subsystem marked as pending, sort key)
OBJECTS = {"/firewall/rule": ("rules", RULE, None, None), "/firewall/alias": ("aliases", ALIAS, "aliases", None),
           "/firewall/nat/port_forward": ("forwards", FORWARD, "natconf", None), "/interface/vlan": ("vlans", VLAN, None, None),
           "/services/dns_resolver/host_override": ("hosts", HOST, "unbound", lambda o: o["host"])}
LISTS = {"/firewall/rules": "rules", "/firewall/aliases": "aliases", "/firewall/nat/port_forwards": "forwards",
         "/interface/vlans": "vlans", "/services/dns_resolver/host_overrides": "hosts"}
APPLY = {"/interface/apply": ("interfaces",), "/firewall/apply": ("aliases", "natconf"),
         "/services/dhcp_server/apply": ("dhcpd",), "/services/dns_resolver/apply": ("unbound",)}


class FakePfsense(fakepve.FakePve):
    KEY = "0123456789abcdef0123456789abcdef"

    def __init__(self, represent="descr"):
        self.represent = represent
        self.dirty, self.applied, self.denied, self.actions = set(), [], set(), []
        self.clock = 1700000000
        self.interfaces = {}
        for iid, port, descr, ip in (("wan", "em0", "WAN", "198.51.100.2"), ("lan", "em1", "LAN", "10.0.0.1"), ("opt1", "em1.21", "KUNDEN", "10.21.0.1")):
            self.interfaces[iid] = self.complete(INTERFACE, {"if": port, "descr": descr, "enable": True, "typev4": "static", "ipaddr": ip, "subnet": 24,
                                                             "blockpriv": iid == "wan", "blockbogons": iid == "wan"})
        self.vlans = [self.complete(VLAN, {"if": "em1", "tag": 21, "descr": "Kunden"})]
        self.aliases = [self.complete(ALIAS, {"name": "webserver", "type": "host", "address": ["10.0.0.50", "10.0.0.51"], "detail": ["eins", "zwei"]}),
                        self.complete(ALIAS, {"name": "webports", "type": "port", "address": ["80", "443"], "detail": ["", ""]})]
        lan, wan = self.name_of("lan"), self.name_of("wan")
        self.rules, self.forwards, self.outbound = [], [], []
        self.hosts = [self.complete(HOST, {"host": "nas", "domain": "intern.test", "ip": ["10.0.0.9"]})]
        self.dhcp = {"lan": dict(self.complete(DHCP, {"interface": lan, "enable": True, "range_from": "10.0.0.100", "range_to": "10.0.0.199"}), staticmap=[])}
        self.services = [{"name": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
                         {"name": "dpinger", "description": "Gateway Monitoring Daemon", "enabled": True, "status": True},
                         {"name": "openvpn", "description": "OpenVPN server: Büro", "enabled": True, "status": True},
                         {"name": "openvpn", "description": "OpenVPN server: Notfall", "enabled": True, "status": False}]
        rule = {"type": "pass", "ipprotocol": "inet", "source": "any", "destination": "any"}
        for data in (dict(rule, interface=[wan], protocol="tcp", destination="webserver", destination_port="webports", descr="Web"),
                     dict(rule, interface=[lan], protocol="tcp", source=lan, destination=lan + ":ip", destination_port="443", descr="Verwaltung"),
                     dict(rule, interface=[lan], source=lan, descr="LAN darf alles"),
                     dict(rule, interface=[lan], type="block", protocol="udp", destination_port="53", descr="DNS sperren", disabled=True),
                     dict(rule, interface=[wan, lan], floating=True, type="block", source="10.66.0.0/16", quick=True, descr="Quarantäne")):
            self.rules.append(self.new(RULE, data))
        self.live = copy.deepcopy(self.rules)
        super().__init__("pfsense", ["pf"])

    # ---------------------------------------------------------------- objects
    def name_of(self, iid):
        return {"id": iid, "if": self.interfaces[iid]["if"], "descr": self.interfaces[iid]["descr"]}[self.represent]

    @staticmethod
    def complete(fields, data):
        return {k: copy.deepcopy(data.get(k, f.default)) for k, f in fields.items()}

    def new(self, fields, data, old=None):
        """Validated object from the request `data`; unknown fields are ignored like in the original."""
        obj = dict(old, **{k: data[k] for k in fields if k in data}) if old else self.complete(fields, data)
        if old is None:
            self.clock += 1
            obj.update({k: self.clock for k in ("tracker", "created_time") if k in fields and not obj[k]})
        for name, field in fields.items():
            field.check(name, obj, old)
        self.check_references(fields, obj)
        return obj

    def check_references(self, fields, obj):
        names = {self.name_of(i) for i in self.interfaces} | {"any", "enc0", "openvpn"}
        if fields in (RULE, FORWARD):
            for name in obj["interface"] if fields is RULE else [obj["interface"]]:
                if name not in names:
                    raise Refuse(400, "Field `interface` must be one of [%s]" % ", ".join(sorted(names)))
            if fields is RULE and len(obj["interface"]) > 1 and not obj["floating"]:
                raise Refuse(400, "Field `interface` cannot contain more than one value unless `floating` is enabled.")
            hosts = {a["name"] for a in self.aliases if a["type"] != "port"}
            for key in ("source", "destination") + (("target",) if fields is FORWARD else ()):
                value = obj[key].removeprefix("!")
                if key == "target" and value in names:
                    raise Refuse(400, "Field `target` value `%s` is invalid." % value)
                if value not in names | hosts | {"(self)", "l2tp", "pppoe"} and value.removesuffix(":ip") not in names:
                    self.ip(value, key)
            ports = {a["name"] for a in self.aliases if a["type"] == "port"}
            for key in ("source_port", "destination_port", "local_port"):
                value = obj.get(key)
                parts = (value or "1").split(":")
                if value not in ports and (len(parts) > (1 if key == "local_port" else 2) or not all(p.isdigit() and 0 < int(p) < 65536 for p in parts)):
                    raise Refuse(400, "Field `%s` contains invalid port value `%s`." % (key, value))
        if fields is ALIAS:
            if len(obj["detail"]) > len(obj["address"]):
                raise Refuse(400, "Aliases cannot contain more 'detail' items than 'address' items.")
            obj["detail"] += ["Entry added"] * (len(obj["address"]) - len(obj["detail"])) if obj["detail"] else []
        if fields is VLAN and not 1 <= obj["tag"] <= 4094:
            raise Refuse(400, "Field `tag` must be less than or equal to `4094`.")

    @staticmethod
    def ip(value, key):
        try:
            ipaddress.ip_interface(value)
        except ValueError:
            raise Refuse(400, "Field `%s` value `%s` is invalid." % (key, value)) from None

    def edit(self, rows, fields, method, data, subsystem=None, sort=None, unique=None):
        """POST, PATCH, DELETE on a list whose positions are the ids."""
        idx = data.get("id")
        if method != "POST" and not (type(idx) is int and 0 <= idx < len(rows)):
            raise Refuse(404, "Object with ID `%s` does not exist." % idx)
        if method == "GET":
            return dict(rows[idx], id=idx)
        if method == "DELETE":
            obj = rows.pop(idx)
        else:
            obj = self.new(fields, data, rows[idx] if method == "PATCH" else None)
            if unique and any(r[unique] == obj[unique] for i, r in enumerate(rows) if method == "POST" or i != idx):
                raise Refuse(409, "Field `%s` must be unique." % unique)
            if method == "POST":
                idx = len(rows)
                rows.append(obj)
            else:
                rows[idx] = obj
            if data.get("placement") is not None:
                place = min(data["placement"], len(rows))
                rows.insert(place, rows.pop(idx))
            if sort:
                rows.sort(key=sort)
        if subsystem:
            self.dirty.add(subsystem)
        return dict(obj, id=next((i for i, r in enumerate(rows) if r is obj), idx))

    # ---------------------------------------------------------------- requests
    def answer(self, method, path, params, user):
        if path in self.denied:
            raise Refuse(403, "The requested action is not allowed by admin policy")
        if method == "GET" and path in LISTS:
            return [dict(row, id=i) for i, row in enumerate(getattr(self, LISTS[path]))]
        if path in APPLY:
            if method == "POST":
                self.applied.append(path)
                if path == "/firewall/apply":  # the original does not clear the pending state of aliases and NAT
                    self.live = copy.deepcopy(self.rules)
                else:
                    self.dirty -= set(APPLY[path])
            return {"applied": not self.dirty & set(APPLY[path])}
        if path in OBJECTS:
            attr, fields, subsystem, sort = OBJECTS[path]
            rows = getattr(self, attr)
            if attr == "forwards":
                return self.forward(rows, method, params)
            return self.edit(rows, fields, method, params, subsystem, sort, "name" if attr == "aliases" else None)
        if path == "/services/dhcp_server/static_mapping":
            server = self.dhcp.get(params.get("parent_id"))
            if server is None:
                raise Refuse(404, "Parent object does not exist.")
            return dict(self.edit(server["staticmap"], MAPPING, method, params, "dhcpd", lambda o: tuple(map(int, (o["ipaddr"] or "0").split("."))), "mac"),
                        parent_id=params["parent_id"])
        return getattr(self, method + path.replace("/", "_"))(params)

    def forward(self, rows, method, params):
        old = rows[params["id"]] if method in ("PATCH", "DELETE") and params.get("id") in range(len(rows)) else None
        if params.get("associated_rule_id") == "new":
            params["associated_rule_id"] = "nat_%d" % (self.clock + 1)
        obj = self.edit(rows, FORWARD, method, params, "natconf")
        link = (old or obj)["associated_rule_id"]
        if link and link != "pass":
            if method == "DELETE":
                self.rules[:] = [r for r in self.rules if r["associated_rule_id"] != link]
                return obj
            data = {"type": "pass", "interface": [obj["interface"]], "source": obj["source"], "source_port": obj["source_port"],
                    "destination": obj["target"], "destination_port": obj["local_port"], "ipprotocol": obj["ipprotocol"],
                    "protocol": obj["protocol"], "disabled": obj["disabled"], "associated_rule_id": link}
            rule = next((r for r in self.rules if r["associated_rule_id"] == link), None)
            if rule:
                rule.update(self.new(RULE, data, rule))
            else:
                self.rules.append(self.new(RULE, dict(data, descr="Associated rule for port forward rule " + link)))
        return obj

    def GET_interfaces(self, _p):
        return [dict(row, id=iid) for iid, row in self.interfaces.items()]

    def GET_firewall_nat_outbound_mappings(self, _p):
        return self.outbound

    def GET_firewall_nat_one_to_one_mappings(self, _p):
        return []

    GET_routing_static_routes = GET_firewall_nat_one_to_one_mappings

    def write_interface(self, params, old=None):
        obj = self.new(INTERFACE, params, old)
        if obj["typev4"] == "dhcp":
            obj["ipaddr"] = "dhcp"
        if obj["if"] not in {"em0", "em1", "em2"} | {"%s.%d" % (v["if"], v["tag"]) for v in self.vlans}:
            raise Refuse(400, "Field `if` must be one of the available interfaces")
        iid = params.get("id") if old else next("opt%d" % i for i in range(1, 99) if "opt%d" % i not in self.interfaces)
        if any(obj[k] == row[k] for i, row in self.interfaces.items() if i != iid for k in ("if", "descr")):
            raise Refuse(409, "Field `if` must be unique.")
        self.interfaces[iid] = obj
        self.dirty.add("interfaces")
        return dict(obj, id=iid)

    def POST_interface(self, params):
        return self.write_interface(params)

    def PATCH_interface(self, params):
        return self.write_interface(params, self.interfaces[params["id"]])

    def DELETE_interface(self, params):
        if params["id"] == "wan":
            raise Refuse(400, "Interface `wan` cannot be deleted.")
        name = self.name_of(params["id"])
        self.rules[:] = [r for r in self.rules if r["interface"] != [name]]
        self.forwards[:] = [r for r in self.forwards if r["interface"] != name]
        return self.interfaces.pop(params["id"])

    def GET_services_dhcp_servers(self, _p):
        return [dict(row, id=iid, staticmap=[dict(m, id=i, parent_id=iid) for i, m in enumerate(row["staticmap"])]) for iid, row in self.dhcp.items()]

    def POST_services_dhcp_server(self, params):
        iid = next((i for i in self.interfaces if self.name_of(i) == params.get("interface")), None)
        if iid is None or iid in self.dhcp:
            raise Refuse(400, "Field `interface` is invalid.")
        self.dhcp[iid] = dict(self.new(DHCP, params), staticmap=[])
        self.dirty.add("dhcpd")
        return dict(self.dhcp[iid], id=iid)

    def PATCH_services_dhcp_server(self, params):
        self.dhcp[params["id"]].update(self.new(DHCP, params, {k: v for k, v in self.dhcp[params["id"]].items() if k in DHCP}))
        self.dirty.add("dhcpd")
        return dict(self.dhcp[params["id"]], id=params["id"])

    # ---------------------------------------------------------------- state
    def GET_system_version(self, _p):
        return {"version": "2.8.1-RELEASE", "base": "2.8.1", "patch": "0", "buildtime": "Tue Aug 26 2025"}

    def GET_system_restapi_settings(self, _p):
        return {"represent_interfaces_as": self.represent, "read_only": False}

    def GET_status_system(self, _p):
        return {"platform": "VMware Virtual Machine", "serial": None, "uptime": "12 Days 03 Hours 11 Minutes 05 Seconds", "cpu_model": "QEMU Virtual CPU",
                "cpu_count": 2, "cpu_usage": 7.5, "cpu_load_avg": [0.21, 0.18, 0.1], "mem_usage": 41, "swap_usage": 0, "disk_usage": 12, "mbuf_usage": 3, "temp_c": 47.0, "temp_f": 116.6}

    def GET_status_gateways(self, _p):
        return [{"name": "WAN_GW", "srcip": "198.51.100.2", "monitorip": "198.51.100.1", "delay": 4.2, "stddev": 0.4, "loss": 0.0, "status": "online", "substatus": "none"},
                {"name": "LTE_GW", "srcip": "192.0.2.2", "monitorip": "192.0.2.1", "delay": 0.0, "stddev": 0.0, "loss": 100.0, "status": "down", "substatus": "highloss"}]

    def GET_status_interfaces(self, _p):
        return [{"name": i, "descr": r["descr"], "hwif": r["if"], "macaddr": "00:50:56:00:00:0%d" % n, "enable": r["enable"], "status": "up", "ipaddr": r["ipaddr"], "subnet": str(r["subnet"]),
                 "media": "10Gbase-T <full-duplex>", "inbytes": 10 ** 9 * (n + 1), "outbytes": 3 * 10 ** 8, "inerrs": 0, "outerrs": 0} for n, (i, r) in enumerate(self.interfaces.items())]

    def GET_status_services(self, _p):
        return [dict(s, id=i) for i, s in enumerate(self.services)]

    def POST_status_service(self, params):
        service = self.services[params["id"]]
        if service["name"] != params["name"] or params["action"] not in ("start", "stop", "restart"):
            raise Refuse(400, "Field `name` is invalid.")
        service["status"] = params["action"] != "stop"
        self.actions.append((service["description"], params["action"]))
        return service

    def GET_firewall_states_size(self, _p):
        return {"maximumstates": 200000, "defaultmaximumstates": 200000, "currentstates": 1234}

    def GET_status_dhcp_server_leases(self, _p):
        lan = self.name_of("lan")
        return [{"id": 0, "ip": "10.0.0.101", "mac": "bc:24:11:00:00:03", "hostname": "g101", "if": lan, "starts": "2026/12/22 08:00:00", "ends": "2026/12/22 10:00:00", "active_status": "active", "online_status": "active/online", "descr": None},
                {"id": 1, "ip": "10.0.0.102", "mac": "00:11:22:33:44:55", "hostname": None, "if": lan, "starts": None, "ends": None, "active_status": "expired", "online_status": "idle/offline", "descr": None}]

    def GET_interface_groups(self, _p):
        return []

    def GET_interface_available_interfaces(self, _p):
        used = {r["if"]: r["descr"] for r in self.interfaces.values()}
        ports = ["em0", "em1", "em2"] + ["%s.%d" % (v["if"], v["tag"]) for v in self.vlans]
        return [{"id": i, "if": p, "mac": "00:50:56:00:00:0%d" % i, "dmesg": "Intel(R) PRO/1000", "in_use_by": used.get(p)} for i, p in enumerate(ports)]

    def GET_routing_gateways(self, _p):
        return [{"id": 0, "name": "WAN_GW", "descr": "", "interface": self.name_of("wan"), "ipprotocol": "inet", "gateway": "198.51.100.1", "disabled": False}]

    def GET_firewall_schedules(self, _p):
        return [{"id": 0, "name": "Arbeitszeit", "descr": "Mo–Fr", "active": True}]


class Handler(fakepve.Handler):
    """Envelope and authentication of the REST API."""

    def handle_any(self):
        path, _, query = self.path.partition("?")
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not path.startswith("/api/v2/"):
            return self.send(404, b"<html>nginx</html>", "text/html")
        path = path[len("/api/v2"):]
        if self.headers.get("X-API-Key") != self.host.KEY:
            self.host.calls.append(("DENIED", path, {}, None))
            return self.reply(401, "AUTH_AUTHENTICATION_FAILED", "Authentication failed.")
        params = dict(p.split("=", 1) for p in query.split("&") if p)
        if raw:
            if self.headers.get("Content-Type") != "application/json":
                return self.reply(415, "MEDIA_TYPE", "No content handler")
            params.update(json.loads(raw))
        self.host.calls.append((self.command, path, copy.deepcopy(params), "api"))
        time.sleep(self.host.delay)
        try:
            return self.reply(200, "SUCCESS", "", self.host.answer(self.command, path, params, None))
        except Refuse as exc:
            return self.reply(exc.status, "REFUSED", str(exc))
        except AttributeError:
            return self.send(404, b"<html>nginx</html>", "text/html")

    def reply(self, status, rid, message, data=None):
        return self.send(status, json.dumps({"code": status, "status": "", "response_id": rid, "message": message, "data": [] if data is None else data}).encode())

    do_GET = do_POST = do_PATCH = do_DELETE = handle_any


FakePfsense.handler = Handler
FakePfsense.delay = 0
