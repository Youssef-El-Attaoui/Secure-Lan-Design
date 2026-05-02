# 🔒 Secure LAN Design

Design and simulation of a segmented enterprise LAN with multiple VLANs and a Python-based firewall rule engine (ACL simulator).

## Network Architecture

```
                        [INTERNET]
                             |
                        [FIREWALL]
                             |
              ┌──────────────┼──────────────┐
              │              │              │
         [VLAN 10]      [VLAN 20]      [VLAN 30]
            RH           Finance           IT
        192.168.10.0   192.168.20.0   192.168.30.0
              │              │              │
              └──────────────┼──────────────┘
                             │
                           [DMZ]
                         10.0.0.0/28
                     WEB Server | MAIL Server
```

## VLANs

| VLAN | Department | Subnet | Hosts |
|------|-----------|--------|-------|
| VLAN 10 | RH | 192.168.10.0/24 | 2 PCs, 1 Printer |
| VLAN 20 | Finance | 192.168.20.0/24 | 2 PCs, 1 Server |
| VLAN 30 | IT | 192.168.30.0/24 | 1 PC, 1 Server, FW Mgmt |
| DMZ | Public | 10.0.0.0/28 | Web Server, Mail Server |

## Firewall Rules (ACL)

| Rule | Source | Destination | Port | Action |
|------|--------|-------------|------|--------|
| 1 | IT (VLAN 30) | Any | Any | ✅ ALLOW |
| 2 | RH → Finance | Finance | Any | ❌ DENY |
| 3 | Finance → RH | RH | Any | ❌ DENY |
| 4 | RH | DMZ | 80,443 | ✅ ALLOW |
| 5 | Finance | DMZ | 80,443 | ✅ ALLOW |
| 6 | Any | DMZ | 22 (SSH) | ❌ DENY |
| 7 | IT | DMZ | 22 (SSH) | ✅ ALLOW |
| 100 | Any | Any | Any | ❌ DENY (default) |

## Tech Stack

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Networking](https://img.shields.io/badge/Networking-VLAN%2FACL-green)
![Security](https://img.shields.io/badge/Security-Firewall-red)

## Usage

```bash
git clone https://github.com/Youssef-El-Attaoui/secure-lan-design.git
cd secure-lan-design
python firewall_simulator.py
```

## Sample Output

```
🧪 FIREWALL SIMULATION TESTS
✅ [ALLOW] Rule# 1 | IT → RH              :any   | IT VLAN has full access
❌ [DENY]  Rule# 2 | RH → Finance         :any   | RH cannot access Finance VLAN
✅ [ALLOW] Rule# 4 | RH → WEB Server      :80    | RH can access DMZ on HTTP/HTTPS
❌ [DENY]  Rule# 6 | Finance → DMZ        :22    | SSH to DMZ denied
✅ [ALLOW] Rule# 7 | IT → DMZ             :22    | IT can SSH to DMZ servers
```

---

**Author:** Youssef El Attaoui — Master Cybersecurity, Cloud & Networks @ Éstiam Paris
