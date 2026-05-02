#!/usr/bin/env python3
"""
Secure LAN Design - Youssef El Attaoui
Simulates a segmented local network with multiple subnets
and a basic firewall filtering engine.
"""

import ipaddress
import json
from datetime import datetime

# ─────────────────────────────────────────────
#  NETWORK TOPOLOGY
# ─────────────────────────────────────────────
NETWORK_TOPOLOGY = {
    "VLAN_10_RH": {
        "subnet": "192.168.10.0/24",
        "gateway": "192.168.10.1",
        "hosts": [
            {"name": "RH-PC-01",      "ip": "192.168.10.10", "mac": "AA:BB:CC:00:10:01"},
            {"name": "RH-PC-02",      "ip": "192.168.10.11", "mac": "AA:BB:CC:00:10:02"},
            {"name": "RH-Printer-01", "ip": "192.168.10.20", "mac": "AA:BB:CC:00:10:03"},
        ]
    },
    "VLAN_20_Finance": {
        "subnet": "192.168.20.0/24",
        "gateway": "192.168.20.1",
        "hosts": [
            {"name": "FIN-PC-01",      "ip": "192.168.20.10", "mac": "AA:BB:CC:00:20:01"},
            {"name": "FIN-PC-02",      "ip": "192.168.20.11", "mac": "AA:BB:CC:00:20:02"},
            {"name": "FIN-Server-01",  "ip": "192.168.20.50", "mac": "AA:BB:CC:00:20:03"},
        ]
    },
    "VLAN_30_IT": {
        "subnet": "192.168.30.0/24",
        "gateway": "192.168.30.1",
        "hosts": [
            {"name": "IT-PC-01",       "ip": "192.168.30.10", "mac": "AA:BB:CC:00:30:01"},
            {"name": "IT-Server-01",   "ip": "192.168.30.50", "mac": "AA:BB:CC:00:30:02"},
            {"name": "IT-FW-Mgmt",     "ip": "192.168.30.99", "mac": "AA:BB:CC:00:30:03"},
        ]
    },
    "DMZ": {
        "subnet": "10.0.0.0/28",
        "gateway": "10.0.0.1",
        "hosts": [
            {"name": "WEB-Server",     "ip": "10.0.0.5",  "mac": "AA:BB:CC:00:40:01"},
            {"name": "MAIL-Server",    "ip": "10.0.0.6",  "mac": "AA:BB:CC:00:40:02"},
        ]
    }
}

# ─────────────────────────────────────────────
#  FIREWALL RULES (ACL)
# ─────────────────────────────────────────────
FIREWALL_RULES = [
    # Rule format: {id, src, dst, port, protocol, action, description}
    {
        "id": 1,
        "src":      "192.168.30.0/24",
        "dst":      "any",
        "port":     "any",
        "protocol": "any",
        "action":   "ALLOW",
        "desc":     "IT VLAN has full access"
    },
    {
        "id": 2,
        "src":      "192.168.10.0/24",
        "dst":      "192.168.20.0/24",
        "port":     "any",
        "protocol": "any",
        "action":   "DENY",
        "desc":     "RH cannot access Finance VLAN"
    },
    {
        "id": 3,
        "src":      "192.168.20.0/24",
        "dst":      "192.168.10.0/24",
        "port":     "any",
        "protocol": "any",
        "action":   "DENY",
        "desc":     "Finance cannot access RH VLAN"
    },
    {
        "id": 4,
        "src":      "192.168.10.0/24",
        "dst":      "10.0.0.0/28",
        "port":     "80,443",
        "protocol": "TCP",
        "action":   "ALLOW",
        "desc":     "RH can access DMZ web/mail on HTTP/HTTPS"
    },
    {
        "id": 5,
        "src":      "192.168.20.0/24",
        "dst":      "10.0.0.0/28",
        "port":     "80,443",
        "protocol": "TCP",
        "action":   "ALLOW",
        "desc":     "Finance can access DMZ on HTTP/HTTPS"
    },
    {
        "id": 6,
        "src":      "any",
        "dst":      "10.0.0.0/28",
        "port":     "22",
        "protocol": "TCP",
        "action":   "DENY",
        "desc":     "SSH to DMZ allowed only from IT"
    },
    {
        "id": 7,
        "src":      "192.168.30.0/24",
        "dst":      "10.0.0.0/28",
        "port":     "22",
        "protocol": "TCP",
        "action":   "ALLOW",
        "desc":     "IT can SSH to DMZ servers"
    },
    {
        "id": 100,
        "src":      "any",
        "dst":      "any",
        "port":     "any",
        "protocol": "any",
        "action":   "DENY",
        "desc":     "Default deny all (implicit)"
    }
]

# ─────────────────────────────────────────────
#  FIREWALL ENGINE
# ─────────────────────────────────────────────
class Firewall:
    def __init__(self, rules: list):
        self.rules = sorted(rules, key=lambda x: x["id"])
        self.log = []

    def _ip_matches(self, ip: str, pattern: str) -> bool:
        if pattern == "any":
            return True
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return ip == pattern

    def _port_matches(self, port: str, rule_port: str) -> bool:
        if rule_port == "any":
            return True
        allowed = [p.strip() for p in rule_port.split(",")]
        return port in allowed

    def check(self, src_ip: str, dst_ip: str, port: str = "80", protocol: str = "TCP") -> dict:
        for rule in self.rules:
            if (self._ip_matches(src_ip, rule["src"]) and
                    self._ip_matches(dst_ip, rule["dst"]) and
                    self._port_matches(port, rule["port"])):

                result = {
                    "src": src_ip, "dst": dst_ip,
                    "port": port, "protocol": protocol,
                    "action": rule["action"],
                    "rule_id": rule["id"],
                    "reason": rule["desc"],
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
                self.log.append(result)
                return result

        # Should not reach here due to default deny rule
        return {"action": "DENY", "reason": "No matching rule"}

    def display_log(self):
        print("\n📋 Firewall Log:")
        print("-" * 70)
        for entry in self.log:
            icon = "✅" if entry["action"] == "ALLOW" else "❌"
            print(f"{icon} [{entry['action']:5}] Rule#{entry['rule_id']:3} | "
                  f"{entry['src']:16} → {entry['dst']:16} :{entry['port']:5} | "
                  f"{entry['reason']}")


# ─────────────────────────────────────────────
#  DISPLAY TOPOLOGY
# ─────────────────────────────────────────────
def display_topology():
    print("\n🌐 NETWORK TOPOLOGY")
    print("=" * 60)
    for vlan, data in NETWORK_TOPOLOGY.items():
        print(f"\n  📦 {vlan}")
        print(f"     Subnet  : {data['subnet']}")
        print(f"     Gateway : {data['gateway']}")
        print(f"     Hosts   :")
        for host in data["hosts"]:
            print(f"       • {host['name']:20} {host['ip']:16} {host['mac']}")


def display_rules():
    print("\n🔥 FIREWALL RULES (ACL)")
    print("=" * 60)
    for rule in FIREWALL_RULES:
        action_icon = "✅" if rule["action"] == "ALLOW" else "❌"
        print(f"  Rule #{rule['id']:3} {action_icon} [{rule['action']:5}] "
              f"src:{rule['src']:20} dst:{rule['dst']:20} port:{rule['port']}")
        print(f"           → {rule['desc']}")


# ─────────────────────────────────────────────
#  MAIN - SIMULATION
# ─────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  SECURE LAN DESIGN - Youssef El Attaoui")
    print("  Master Cybersecurity, Cloud & Networks")
    print("=" * 60)

    display_topology()
    display_rules()

    fw = Firewall(FIREWALL_RULES)

    print("\n\n🧪 FIREWALL SIMULATION TESTS")
    print("=" * 60)

    test_cases = [
        ("192.168.10.10", "192.168.20.10", "any",  "TCP",  "RH → Finance (should DENY)"),
        ("192.168.10.10", "10.0.0.5",      "80",   "TCP",  "RH → WEB Server HTTP (should ALLOW)"),
        ("192.168.20.10", "10.0.0.5",      "443",  "TCP",  "Finance → WEB Server HTTPS (should ALLOW)"),
        ("192.168.20.10", "10.0.0.5",      "22",   "TCP",  "Finance → DMZ SSH (should DENY)"),
        ("192.168.30.10", "10.0.0.5",      "22",   "TCP",  "IT → DMZ SSH (should ALLOW)"),
        ("192.168.30.10", "192.168.10.10", "any",  "TCP",  "IT → RH (should ALLOW)"),
        ("192.168.10.10", "192.168.30.10", "any",  "TCP",  "RH → IT (should DENY - default)"),
    ]

    for src, dst, port, proto, desc in test_cases:
        result = fw.check(src, dst, port, proto)
        icon = "✅" if result["action"] == "ALLOW" else "❌"
        print(f"\n  Test: {desc}")
        print(f"  {icon} {result['action']} → Rule #{result['rule_id']} : {result['reason']}")

    fw.display_log()

    # Export
    with open("firewall_log.json", "w") as f:
        json.dump(fw.log, f, indent=2)
    print(f"\n[+] Log exported: firewall_log.json")


if __name__ == "__main__":
    main()
