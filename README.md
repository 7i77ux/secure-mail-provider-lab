# Secure Mail Provider Lab

Design, hardening, monitoring and incident response of a mail and messaging provider, built and defended in an isolated lab network over five weeks.

**Context:** *Cyber Defense and Forensics* (I-CYSI-003), University of Mons (UMONS), Belgium, November-December 2026. Team project of two students. Each team ran one provider of a simulated Internet; the course instructor acted as the attacker throughout the project.

**Author:** Calogero Maria

---

## At a glance

| | |
|---|---|
| Service | Mail provider for the companies of the lab network: addresses `@group4.umons`, mail exchanged in both directions with the other providers, a public onboarding portal |
| Stack | pfSense, BIND9, nginx, Postfix, Dovecot, MariaDB, Suricata, Wazuh, on Debian 13 and Ubuntu 26.04 virtual machines |
| Network | One public address, a DMZ for the exposed servers and an internal LAN for the SIEM and the clients |
| Security | TLS on every service with a single multi-SAN certificate, least-privilege mail accounts in a database, IDS with custom rules, SIEM with file integrity monitoring and automatic blocking of brute-force attempts |
| Incident | A worm planted through the VM templates gained root on four machines and installed nightly backdoors; investigated, contained and cleaned without stopping the service |
| Risk analysis | EBIOS Risk Manager (ANSSI), mapped to NIS2 article 21 and MITRE ATT&CK |

**Key numbers**
- **11,279** packets from our servers to the attacker's command server blocked by the firewall in 58 hours, **0** passed.
- **0** logins with the two backdoors the attacker installed, verified in the SSH journals of every machine.
- **53,480** Suricata rules loaded, 3 of them written for this attacker; an alert reaches the SIEM in about **16 seconds**.
- **600 s** automatic block of any source that brute-forces SMTP submission, IMAP or SSH.

---

## Architecture

```
                     Lab network (one /16 per team, gateway and resolver 10.4.255.254)
                                            |
                                  [ pfSense 2.7.2 firewall ]
                        WAN 10.4.255.1 = the provider's only public address
                port forwards: 53 -> ns1 | 80, 443, 25, 587, 993 -> welcome
                     |                                              |
         DMZ 10.4.2.0/24 (exposed servers)                LAN 10.4.1.0/24 (internal)
         - ns1      10.4.2.10  BIND9                      - SIEM  10.4.1.5   Wazuh 4.14
         - welcome  10.4.2.11  nginx, Postfix,            - clients (DHCP 10.4.1.10-50)
                               Dovecot, MariaDB,
                               Suricata IDS               The DMZ cannot reach the LAN,
                                                          except the Wazuh agents (1514-1515)
```

Details: [docs/01-architecture.md](docs/01-architecture.md).

---

## Repository

| Path | Content |
|---|---|
| [docs/01-architecture.md](docs/01-architecture.md) | Networks, machines, firewall rules and the reasons behind them |
| [docs/02-services.md](docs/02-services.md) | DNS, web portal, mail (Postfix, Dovecot, MariaDB): design and hardening |
| [docs/03-tls-pki.md](docs/03-tls-pki.md) | Certificate chain, one certificate for web and mail, how it was requested and deployed |
| [docs/04-detection-and-response.md](docs/04-detection-and-response.md) | Suricata IDS, Wazuh SIEM, active response, blind spots |
| [docs/05-incident-report.md](docs/05-incident-report.md) | Forensic report of the worm: detection, timeline, evidence, extent, containment, NIS2 assessment |
| [docs/06-risk-analysis-ebios-rm.md](docs/06-risk-analysis-ebios-rm.md) | EBIOS Risk Manager analysis, NIS2 baseline, ATT&CK-mapped scenarios, treatment |
| [docs/07-verification-guide.md](docs/07-verification-guide.md) | Read-only commands to check every service, with the expected result |
| [docs/08-rebuild-runbook.md](docs/08-rebuild-runbook.md) | How to rebuild the environment from zero |
| [docs/09-lessons-learned-and-next-steps.md](docs/09-lessons-learned-and-next-steps.md) | What went wrong, what we learned, what comes next |
| [evidence/](evidence/) | Screenshots and reports of automated checks taken on the live system (secrets redacted) |
| [presentation/](presentation/) | Final presentation (PowerPoint and PDF) |

---

## My role

I led the security engineering and the operations of the project:

- web portal and its automated, verified deployment;
- TLS: key and certificate request, deployment on HTTPS, SMTP, submission and IMAPS;
- mail hardening, the implementation and review of the virtual mailboxes, authenticated submission on port 587;
- Suricata IDS and the custom detection rules for the attacker's worm;
- Wazuh SIEM: agents, file integrity monitoring of the persistence paths, active response;
- the incident investigation, the forensic evidence and the step-by-step disinfection of every machine;
- the EBIOS RM risk analysis;
- read-only health and regression checks, and the documentation.

I also contributed to the network segmentation, the DNS service and the mail architecture.

---

## Resources and reproducibility

The computing and network resources were **allocated by UMONS** for the course: a project pool on the university's Proxmox VE cluster (16 vCPU, 24 GB of RAM and 200 GB of disk per team), the VM templates (Debian 13, Ubuntu 26.04, pfSense 2.7.2), the lab network with its gateway and DNS resolver, and the course certificate authority that signed the server certificates. The lab network is isolated: it is not reachable from the Internet.

**To reproduce the experiment, a /16 network must be allocated** to the environment (here `10.4.0.0/16`). It is split into the segments shown above:

| Segment | Range used | Purpose |
|---|---|---|
| WAN | `10.4.255.0/24` | Shared with the lab: gateway and resolver `.254`, the firewall's public address `.1` |
| DMZ | `10.4.2.0/24` | Exposed servers, behind NAT |
| LAN | `10.4.1.0/24` | SIEM and clients, behind NAT |

The other teams of the lab each used their own /16 (`10.X.0.0/16`), which is why the firewall must accept traffic from private addresses on its WAN side. The steps are in [docs/08-rebuild-runbook.md](docs/08-rebuild-runbook.md).

---

## Note on the content

All addresses are private addresses of the isolated lab network. Passwords, keys and password hashes are not published; where an original report contained one, it is marked `[redacted]`. The worm's code is not included, only its indicators of compromise.
