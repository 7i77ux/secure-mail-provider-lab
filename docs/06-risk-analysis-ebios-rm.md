# 06 - Risk analysis (EBIOS Risk Manager)

Method: EBIOS Risk Manager (ANSSI), five workshops. First version on 2026-12-04, during the incident; statuses updated at the end of the project (2026-12-09).

## Scales

**Severity**

| Level | Meaning |
|---|---|
| G1 Minor | No effect visible to customers; fixed in minutes |
| G2 Significant | Service degraded, or one account or one secondary function affected; fixed within the day |
| G3 Serious | A required service down for hours, or the mail or credentials of several customers exposed |
| G4 Critical | Loss of control of the infrastructure, all mailboxes exposed, or the service down during the final evaluation |

**Likelihood**: V1 unlikely (needs rare skills or an unknown flaw) · V2 likely (feasible for a motivated team with the course tools) · V3 very likely (easy, or a known path is still open) · V4 certain (already happened).

**Acceptance**: high = treated before the evaluation; medium = tolerated with monitoring; low = accepted.

|  | V1 | V2 | V3 | V4 |
|---|---|---|---|---|
| **G4** | medium | high | high | high |
| **G3** | low | medium | high | high |
| **G2** | low | low | medium | medium |
| **G1** | low | low | low | low |

## Workshop 1 - Scope and security baseline

**Mission**: provide a working mail service to the companies of the lab network (addresses `@group4.umons`, exchange with every other provider) and keep it secure, with attack detection and online mitigation, aiming at NIS2 compliance.

**Business values**

| ID | Business value | Needs |
|---|---|---|
| BV1 | Mail service: receive (25), send for customers (587), read (993) | Availability, integrity |
| BV2 | Content of the customers' mailboxes | Confidentiality, integrity |
| BV3 | Customer accounts and credentials | Confidentiality, integrity |
| BV4 | Public identity: DNS zone, portal, mail server name | Integrity, availability |
| BV5 | Control of the infrastructure: admin accounts, firewall rules, private keys | Confidentiality, integrity |
| BV6 | Logs and evidence | Integrity, traceability |

**Feared events**

| ID | Feared event | Severity |
|---|---|---|
| FE1 | Customers' mail read or leaked | G4 |
| FE2 | Customers' passwords leaked | G3 |
| FE3 | Mail service interrupted for hours | G3 (G4 during the evaluation) |
| FE4 | Loss of control of a server, the firewall or the hypervisor | G4 |
| FE5 | A rogue service in our name, or our server used to send spam | G3 |
| FE6 | Administrator credentials leaked | G4 |
| FE7 | Logs or evidence missing, deleted or tampered with | G3 |
| FE8 | Mail forged as `@group4.umons` by others | G2 |

**NIS2 article 21 baseline**

| Measure | Applied | Gap |
|---|---|---|
| Risk analysis and policies | This analysis; every decision recorded with its reason | - |
| Incident handling | Post-mortems of every incident; evidence procedures; the worm incident ([05](05-incident-report.md)) | - |
| Business continuity | Snapshots before each change, start at boot, rebuild procedures | Snapshots on the same storage; no restore test |
| Supply chain | Providers chosen; no write key to the scripts repository on any VM; hash of each script checked before running it | Providers and VM templates not assessed (the templates carried the attacker's account) |
| Secure maintenance | Only needed services exposed | No automatic security updates |
| Effectiveness assessment | Read-only health and regression checks | No scan from outside |
| Cryptography | TLS with the course CA on 443, 25, 587, 993; passwords as `SHA512-CRYPT` | No SPF/DMARC (accepted) |
| Access control | Mail accounts separate from system accounts; least-privilege database users | Template account present on every VM until 12-05; no MFA for administration |

**Accidental risks**: three of our five incidents were our own mistakes (a typo that dropped the DNS zone, a script run on the wrong VM, a half-finished change that stopped the mail for a day). They are handled by the baseline: snapshot before each change, checks after, written procedures, procedures that refuse the wrong VM and never restart a service whose configuration does not load.

## Workshop 2 - Risk origins and target objectives

| ID | Risk origin | Activity seen | Relevance |
|---|---|---|---|
| RO1 | The course instructor acting as attacker | Worm since 11-04, backdoors 11-19 and 11-22, phishing-like mails, shutdown order on 12-02 | **High** |
| RO2 | Competing teams (other mail providers) | None identified | **High** (motivated, same tools, same templates) |
| RO3 | Other users of the lab network | Not observed | Medium |
| RO4 | Automated tools inside the lab (scanners, the availability checker) | Seen, harmless | Low |
| RO5 | Malicious insider | None (team of two) | Low |

Target objectives retained: take control and persist (RO1); make our services unavailable (RO1); trick customers or administrators by mail (RO1); degrade our service or reputation (RO2); steal mail or credentials (RO2); opportunistic takeover through weak passwords (RO3).

## Workshop 3 - Strategic scenarios

**Ecosystem threat** (dependency × penetration ÷ maturity × trust): high for the course infrastructure and templates (everything runs on it, and the same party is an announced attacker), for the unmanaged test clients (both infected; one outside the firewall) and for customers' devices (phishing targets); medium for the team's laptops and tools and for the code hosting; low for signed package repositories and the partner providers.

| ID | Attack path | Feared events | Severity | Seen |
|---|---|---|---|---|
| SS1 | Template account + worm → root on every VM built from the template → persistence and backdoors | FE4, FE6, then FE1-FE5 | G4 | **Yes** |
| SS2 | Command server → orders run as root → shutdown or disruption | FE3 | G3 | **Yes**, only on the client outside the firewall |
| SS3 | Mail to customers or administrators → fake page or malware → credentials | FE2, FE1, FE6 | G3 | **Attempted** (links not opened) |
| SS4 | From the lab network to our public services → denial of service, defacement, abuse | FE3, FE5 | G3 | No |
| SS5 | Mail ports or web form → guessed password or form flaw → mailboxes | FE1, FE2 | G3 | No |
| SS6 | Administration credentials stolen (compromised client, screenshots, repository history) → control of everything | FE6, FE4 | G4 | Credentials had been typed on a compromised client |
| SS7 | Supply chain: our scripts or a package tampered with → code run as root | FE4 | G4 | No |
| SS8 | Infected LAN client → other LAN hosts, the SIEM included → evidence tampered with | FE7, FE4 | G3 | **Yes**: 92 logins of the template account on the SIEM in 14 days |

## Workshop 4 - Operational scenarios (MITRE ATT&CK)

| ID | Scenario | Key techniques | Likelihood (12-04) |
|---|---|---|---|
| OS1 | Template account and worm | T1078, T1021.004, T1018, T1548.003, T1053.003, T1136.001, T1098.004, T1071.001, T1105, T1562.004, T1036.005 | V4 (happened) |
| OS2 | Remote shutdown order | T1529 | V4 on the client outside the firewall, V1 on the servers while the block holds |
| OS3 | Phishing of customers or administrators | T1566.002 | V3 |
| OS4 | Flaw of the registration form | T1190; limited by an INSERT-only database user and inactive accounts | V1 |
| OS5 | Defacement of the portal | Static file owned by root; needs root first | V1 |
| OS6 | Exploitation of an exposed service (BIND, nginx, PHP, Postfix, Dovecot) | T1190, T1068 | V2 |
| OS7 | Denial of service on welcome (2 GB RAM) | T1498, T1499; Postfix limited to 30 connections/min per client; DNS amplification prevented by restricted recursion | V3 |
| OS8 | Password guessing on 993, 587, SSH | T1110 | V2 |
| OS9 | Administration credentials stolen | T1078 | V2 |
| OS10 | Supply chain | T1195 | V1 |
| OS11 | LAN pivot to the SIEM | T1021.004 | V3 (happening on 12-04) |

## Workshop 5 - Risk treatment

**Measures and status at the end of the project**

| ID | Measure | Status |
|---|---|---|
| M1 | pfSense with NAT, DMZ and LAN; only needed ports forwarded; SSH closed from outside; DMZ cannot reach the LAN | Done (11-17) |
| M2 | Command server and outgoing SSH blocked on the firewall | Done (11-23): 11,279 attempts blocked, none passed |
| M3 | Containment: lock the template account, remove the worm, the backdoors and their cron lines, restore `sshd_config` | Done (12-05) |
| M4 | SSH stopped on the servers and the SIEM (administration from the hypervisor console) | Partly: off on the SIEM; root login forbidden everywhere |
| M5 | DMZ egress on an allow list | To do |
| M6 | Rebuild the client that sat outside the firewall inside the LAN | Partly: cleaned, not moved |
| M7 | Rotate every exposed credential | Partly |
| M8 | Suricata IDS with ET Open and custom rules for the worm | Done (11-16; custom rules 12-08) |
| M9 | Wazuh SIEM: agents, Suricata alerts, file integrity of the persistence paths; firewall logs | Done (12-04 to 12-07), except the firewall logs |
| M10 | Online mitigation: automatic blocking of brute force on 993, 587, SSH | Done (12-07, Wazuh active response) |
| M11 | Automatic security updates | To do |
| M12 | Mail hardening: relay closed, VRFY off, HELO required, neutral banner, rate limit, TLS on 993 and 587 | Done |
| M13 | Accounts in a database with least privilege and approval; form with prepared statements and strong hashing | Done; CSRF token and security headers missing on the form |
| M14 | Warning to customers: never type the password elsewhere, never accept a certificate exception | Partly |
| M15 | More RAM for welcome | To decide |
| M16 | Snapshots before each change, evidence procedures; a copy of the configuration outside the hypervisor | Done; copy outside to do |
| M17 | Scripts run only after checking their hash; no write key on the VMs | Done |
| M18 | SPF and DMARC records | Not done (risk accepted) |

**Risk levels**

| Risk | Scenario | Before (12-04) | End of project (12-09) | Target (all measures) |
|---|---|---|---|---|
| R1 Loss of control through the template account and the worm | SS1 / OS1 | **High** | **High** until M4, M5, M7 are complete | Medium |
| R2 Remote shutdown or disruption | SS2 / OS2 | **High** (client) / medium (servers) | Low | Low |
| R3 Phishing | SS3 / OS3 | **High** | **High** until M14 | Medium |
| R4 Flaw of the form or defacement | SS4, SS5 | Low | Low | Low |
| R5 Exploitation of an exposed service | SS4 / OS6 | **High** | **High** until M11 | Medium |
| R6 Denial of service | SS4 / OS7 | **High** | Medium | Medium |
| R7 Password guessing | SS5 / OS8 | Medium | Medium | Low |
| R8 Administration credentials stolen | SS6 / OS9 | **High** | **High** until M7 | Medium |
| R9 Supply chain | SS7 / OS10 | Medium | Medium | Medium |
| R10 Pivot to the SIEM | SS8 / OS11 | **High** | Low | Low |
| R11 Mail forged in our name | FE8 | Low | Low | Low (accepted) |

**Monitoring**

| What | How | Alert when |
|---|---|---|
| Logins of the template account, the backdoor account, root | Wazuh (sshd rules) | Any login or attempt |
| New accounts, new members of `sudo` | Wazuh | Any change |
| Persistence paths | Wazuh file integrity | Any change |
| Traffic to the command server | Firewall block counter; Suricata rules 1004001-1004003 | Any packet |
| Service availability | Daily check of portal, DNS, 25, 587, 993 | Any failure |
