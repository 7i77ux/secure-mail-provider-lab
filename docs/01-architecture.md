# 01 - Architecture

## Goals

1. Expose **only** the services customers and other providers need, on **one** public address.
2. Keep the exposed servers apart from everything else, so a compromised server cannot reach the internal machines.
3. Keep the security monitoring (SIEM) out of reach of the exposed servers, while still receiving their logs.
4. Stay administrable when something breaks: every machine can be reached from the hypervisor console, with snapshots before each change.

## Addressing

Each team of the lab received one /16. Ours was `10.4.0.0/16`.

| Item | Value |
|---|---|
| Lab gateway and DNS resolver | `10.4.255.254` |
| Our public address (pfSense WAN) | `10.4.255.1/24` |
| DMZ | `10.4.2.0/24`, gateway `10.4.2.1` |
| LAN | `10.4.1.0/24`, gateway `10.4.1.1`, DHCP `10.4.1.10-50` |
| Hypervisor bridges | `vnet4` (lab side), `vnet4i1` (DMZ), `vnet4i2` (LAN) |

## Machines

| Machine | OS | Resources | Address | Role |
|---|---|---|---|---|
| pfSense | pfSense 2.7.2 | - | WAN `10.4.255.1`, DMZ `10.4.2.1`, LAN `10.4.1.1` | Firewall, NAT, DHCP of the LAN |
| ns1 | Debian 13 | 2 vCPU, 2 GB | `10.4.2.10` (DMZ) | Authoritative DNS for `group4.umons` (BIND9) |
| welcome | Debian 13 | 2 vCPU, 2 GB | `10.4.2.11` (DMZ) | Web portal (nginx, PHP form), mail (Postfix, Dovecot, MariaDB), Suricata IDS |
| SIEM | Ubuntu 26.04 | 4 vCPU, 8 GB, 60 GB | `10.4.1.5` (LAN) | Wazuh 4.14 all-in-one: manager, indexer, dashboard |
| Clients | Debian / Ubuntu desktop | - | LAN (DHCP) | Customer side: Thunderbird and Firefox with the course root CA |

## pfSense

### Interfaces

| Interface | Address | Policy | Notes |
|---|---|---|---|
| WAN | `10.4.255.1/24`, gateway `10.4.255.254` | Default deny | "Block private networks" and "Block bogon networks" are **off**: every other team uses `10.X` addresses, so with the default blocking nobody could reach us |
| DMZ | `10.4.2.1/24` | Default deny + explicit rules | No DHCP: servers have static addresses |
| LAN | `10.4.1.1/24` | Default allow | DHCP for the clients; web interface of pfSense reachable from here only |

### Port forwards (WAN `10.4.255.1`)

| Port | Destination | Service |
|---|---|---|
| 53 UDP/TCP | ns1 `10.4.2.10` | DNS |
| 80 TCP | welcome `10.4.2.11` | HTTP, answered with a permanent redirect to HTTPS |
| 443 TCP | welcome | HTTPS portal |
| 25 TCP | welcome | SMTP between mail servers |
| 587 TCP | welcome | Submission for our customers (login required) |
| 993 TCP | welcome | IMAPS |

SSH (22) is **not** forwarded: it cannot be reached from the lab network. The port forward keeps the real source address, so the IDS, the SIEM and the automatic blocking see the actual client, not the firewall.

### Rules

| Interface | Rule | Why |
|---|---|---|
| WAN | Only the port forwards above | Default deny for everything else |
| DMZ | Block all traffic to the attacker's command server `10.222.0.86` (since 2026-11-23) | Cut the worm's orders (see the incident report) |
| DMZ | Block outgoing SSH (since 2026-11-23) | Stop lateral movement from a compromised server to other networks |
| DMZ | Allow ns1 and welcome to the SIEM on TCP 1514-1515 | Wazuh agents: events and enrolment |
| DMZ | Allow everything else **except the LAN** | Servers can reach updates and other providers; they cannot reach internal machines |
| LAN | Default allow | Clients use our and the other providers' services |

Outgoing NAT is automatic: everything leaves as `10.4.255.1`. NAT reflection (pure NAT) lets internal hosts use the public names of our services.

## Design decisions

**Routed NAT instead of a transparent bridge.** A transparent filtering bridge would have kept the original server addresses and the DNS records unchanged. A routed firewall with NAT was chosen instead: it gives real segmentation (a DMZ and a LAN that the DMZ cannot reach), a single public address, and one place to control what leaves the servers. Cost: new internal addresses and DNS records pointing to the firewall.

**pfSense.** It was the firewall template available on the platform, and one VM provides firewall, routing, NAT, DHCP for the LAN and remote logging, all managed from a web interface. Alternatives considered: Debian with nftables (lighter but entirely manual), OPNsense (similar, no template available).

**SIEM in the LAN.** The SIEM holds the evidence of every attack. In the LAN it is unreachable from outside and from the DMZ, apart from the two agent ports.

**Before the firewall** (until 2026-11-17) the network was flat: both servers sat directly on the lab network, with every open port (SSH included) reachable by every team.

## Known limitations

| Limitation | Risk | Planned fix |
|---|---|---|
| DMZ outgoing traffic is open, except the command server and SSH | A compromised server can still exfiltrate data or reach another attacker server | Allow-list: DNS to the resolver, 25 to the other providers, 80/443 to update servers |
| No filtering between machines of the same segment | The worm moved from ns1 to welcome over SSH inside the DMZ | Host firewall on every machine |
| Web and mail on the same VM | A flaw in the web form exposes the mail host | Separate VMs |
| pfSense logs stay on the firewall | They rotate every 6-8 hours and are not in the SIEM | Remote syslog to Wazuh |
| One test client sat outside the firewall | It received an order of the worm that the servers never got | Rebuild it inside the LAN |
