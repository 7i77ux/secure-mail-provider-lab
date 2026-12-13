# 05 - Incident report: the "ice" worm

**Period:** 2026-11-04 → 2026-12-07 · **Investigation:** 2026-12-02 · **Containment and cleaning:** 2026-12-05 · **Times:** CET (firewall logs in UTC)

## 1. Executive summary

The VM templates provided for the course contained a hidden administrator account, `mother`. The course instructor, acting as the attacker, used it to install **ice**, a Python worm that runs as root, spreads over SSH with that account's password and polls a command server (`safeupdate.umons`, `10.222.0.86`) for orders.

Two orders, on 2026-11-19 and 2026-11-22, installed **backdoors that were put back every night by cron**: a hidden administrator `aptusr` and an SSH key for root. On 2026-11-23 we blocked the command server on the firewall: **11,279 packets were blocked in 58 hours and none passed**, so no later order reached the servers. A third order on 2026-12-02 (an hourly forced shutdown) reached only the one test machine that sat outside the firewall.

The backdoors were **never used**: zero logins with them in the journals of every machine. All machines were cleaned on 2026-12-05, one at a time and with full evidence preservation, without interrupting the mail service. Monitoring for a return was added on 2026-12-06/07.

## 2. Detection

- **2026-11-10**: our own read-only health checks found an unknown account, `mother`, member of `sudo` on welcome, with processes running and SSH logins in both directions between ns1 and welcome.
- **2026-11-12**: the worm was identified (`/usr/local/bin/ice.py`, `ice2.py`, started from cron). Because it came with the course templates, it could have been part of the course infrastructure: we chose to observe it read-only and ask the instructor before touching it, and on 2026-11-23 we blocked its command server.
- **2026-12-02 09:28**: a threat mail announced a "release" of stolen data ("today is THE DAY"). The link was not opened; a full investigation started at 10:21.

**Method: logins first, then the commands run as root.**

| Step | Command (read-only) | Finding |
|---|---|---|
| 1 | `journalctl -u ssh --since today \| grep -c 'Accepted password for mother'` | 40 logins on welcome by midday: the worm was very active |
| 2 | `journalctl _COMM=sudo` | At 01:45, from cron (`PWD=/root`): `useradd aptusr` and `usermod -aG sudo aptusr` = a hidden administrator |
| 3 | `id aptusr`, `/etc/shadow` (fields after the hash only) | uid 999 (looks like a system account), password set on 2026-11-19: it already existed, the night only re-created it |
| 4 | `grep -v '^#' /etc/crontab` | `renicer` every night at 01:45 (as `mother`), `resizer` at 01:15 (as root): names copied from real tools |
| 5 | `sha256sum` of both scripts, on every VM | Same hashes everywhere: the same attack on all machines |
| 6 | Reading copies of the scripts (never executed) | Download of an `sshd_config` from the command server, firewall flush, `aptusr` with a clear-text password, an SSH key for root |
| 7 | `ls -la /root/.ssh` | Key rewritten at 02:02 (the nightly script waited 47 minutes on the blocked download) |
| 8 | `pgrep -af 'ice\.py'` | 4 copies of the worm (cleanups of `/tmp` had removed its lock files) |
| 9 | `journalctl -u ssh \| grep -E 'for (aptusr\|root) '` | **0**: backdoors installed but never used |

A note on `sshd_config`: it was **empty** (0 bytes, written at 01:15:01). The nightly script tried to replace it with the attacker's file; the firewall blocked the download and left an empty file. With an empty file OpenSSH uses its built-in defaults, which allow root to log in with a key, and the same script had added a key for root. The door was open, but nobody used it.

## 3. Timeline

| Date | Event |
|---|---|
| 2026-10-22 | `mother` (member of `sudo`) present in the VM templates |
| 11-04 → 11-17 | ice installed as root: welcome and a test client (11-04), ns1 (11-15), the second test client (11-17) |
| 11-10 | `mother` found by our health checks |
| 11-17 | Firewall deployed; servers moved into the DMZ |
| **11-19 13:26-13:40** | **Order 1** on the four VMs: `renicer` (re-creates `aptusr` every night), attacker `sshd_config` |
| **11-22 11:15-12:03** | **Order 2**: `resizer` (SSH key for root every night) |
| **11-23 11:44** | **Command server blocked** on the firewall, outgoing SSH from the DMZ blocked |
| every night | 01:15 and 01:45: backdoors put back |
| 12-02 09:28 | Threat mail; investigation from 10:21 |
| **12-02 10:28** | **Order 3**, only on the client outside the firewall: `regreat`, forced shutdown every hour at :42 |
| 12-05 | Snapshots with RAM of every VM, then containment and cleaning |
| 12-06/07 | Wazuh agents with file integrity monitoring and active response |
| 12-08 | Custom Suricata rules for the worm loaded and tested |

## 4. Evidence preservation

| When | What | Why |
|---|---|---|
| 12-02 | Read-only commands only | No change to timestamps, no warning to the attacker |
| 12-02 | Journals, cron entries, scripts and command outputs copied into `/root/evidence-2026-12-02/` with **SHA-256** fingerprints | Integrity: proof the files did not change after collection |
| 12-02 | Attacker scripts read from copies, never executed | Keep the originals untouched |
| 12-02 | Firewall log copied immediately (`cp -p`, then hashed) | It rotates every 6-8 hours |
| 12-05 | **Hypervisor snapshot with RAM** of every VM before any change | The complete infected state, memory included, kept outside the VMs |
| 12-05 | Attacker files **moved to quarantine**, not deleted, with a manifest (SHA-256, original path, size, date) | Nothing destroyed |
| 12-05 | Every changed file backed up first; the whole session recorded (`script(1)`) | Every step can be reconstructed |

Collection followed the order of volatility: running processes and memory first, then logs that rotate, then files on disk. Two limits, in hindsight: the evidence of 12-02 stayed on the compromised machines until the snapshots (it should have been copied off the host at once), and memory was captured only on 12-05.

## 5. Extent

| Machine | ice | `aptusr` | root key | Shutdown order | Backdoor used |
|---|---|---|---|---|---|
| welcome, ns1 (DMZ) | yes (4 copies) | yes | yes | no | **no** |
| test client (LAN) | yes | yes | yes | no | **no** |
| test client (outside the firewall) | yes | yes | yes | **yes** | **no** |
| SIEM (LAN) | no (only `mother` logins from the infected client) | no | no | no | - |
| pfSense | no: only the admin account, no SSH, every configuration change ours | no | no | no | - |

The firewall log turns a rule into a measure: 11,279 blocked attempts from ns1 (5,647) and welcome (5,632) to the command server, none passed, which explains why the third order reached only the machine outside the firewall.

## 6. Containment and eradication (2026-12-05)

**Principles**
- One procedure per machine that shows what it found, why a step is needed and the exact command, then asks for confirmation (`[y/N]`).
- Nothing deleted: quarantine with a manifest; backups of every file changed.
- A way back: hypervisor snapshots with RAM taken first.
- Clean rather than rebuild: every artefact was known (identical hashes on every VM) and the services had to stay online. The procedure also searched for anything unknown: programs from no package, other cron lines, other keys.

**Order**: welcome (customer services, first infected) → ns1 → LAN client → client outside the firewall (shutdown lines removed first, before its next forced power-off) → SIEM (check only). Each run **locked `mother` first**, so a cleaned machine could not be re-entered from one not yet cleaned.

**Steps on each machine**
1. Lock and expire `mother` (`usermod -L -e 1`: password locked and account expired, which also refuses SSH keys), remove it from `sudo`, end its sessions.
2. Remove the worm's cron lines and the nightly backdoor scripts.
3. Stop the running copies of the worm.
4. Move the worm's files to quarantine.
5. Remove `aptusr`, the root SSH key and the attacker's sudo rules.
6. Restore the distribution's `sshd_config` with `PermitRootLogin no`; validate with `sshd -t` before restarting.
7. Verify, then re-check the next morning, after 01:15 and 01:45, when the backdoors used to come back.

**Results**: welcome 18:06-18:07, ns1 18:26-18:27 (108 cron lines removed, 104 of them the worm's), LAN client 18:32 (second run: nothing left to do), client outside the firewall 18:37-18:38, four minutes before its next scheduled power-off. On the SIEM, `mother` was locked and SSH disabled.

## 7. Monitoring after the incident

- Wazuh agents on ns1 and welcome: file integrity on the persistence paths (`/etc/crontab`, `/usr/bin`, `/usr/local/bin`, `/root/.ssh`), SSH and sudo logs, active response on brute force ([04](04-detection-and-response.md)).
- Suricata rules for the command server's name and address, verified end to end up to the SIEM.

## 8. NIS2 assessment

NIS2 (article 23) requires, for a **significant** incident, an early warning to the CSIRT within 24 hours, a notification within 72 hours, a final report within one month, and information to the affected customers. An incident is significant if it caused, **or is capable of causing**, severe disruption or considerable damage.

**Decision taken**: not significant, no notification, decision documented as the final report. Reasons: the services never stopped; the backdoors were never used; the command server was blocked from 11-23; the instructor's list of teams whose data had been exfiltrated did not include ours; no sign of access to mailboxes or to the database was found.

**Self-assessment**: the worm had root on the mail server, and reads by root leave no log, so it was *capable* of affecting our customers' data. We can state "no sign of access", not "proof of no access". In hindsight, an early warning within 24 hours, closed later as minor, would have been the safer choice: an early warning costs little, a missed notification does not.

## 9. MITRE ATT&CK mapping

| Tactic | Technique | In this incident |
|---|---|---|
| Initial access, persistence | T1078 Valid Accounts | Template account `mother` |
| Lateral movement | T1021.004 Remote Services: SSH | Password logins between machines of the same network |
| Discovery | T1018 Remote System Discovery | Scan of its own /24 |
| Privilege escalation | T1548.003 Sudo | `mother` in `sudo` |
| Persistence | T1053.003 Cron | Nightly re-creation of the backdoors |
| Persistence | T1136.001 Create Local Account, T1098 Account Manipulation | `aptusr` added to `sudo` |
| Persistence | T1098.004 SSH Authorized Keys | Key for root |
| Defense evasion | T1036.005 Match Legitimate Name | `renicer`, `resizer` next to the real tools |
| Defense evasion | T1562.004 Disable or Modify System Firewall | Firewall rules flushed |
| Command and control | T1071.001 Web Protocols, T1105 Ingress Tool Transfer | Orders and files over HTTPS |
| Impact | T1529 System Shutdown/Reboot | `regreat`, hourly power-off |

## 10. Indicators of compromise

| Type | Value |
|---|---|
| Accounts | `mother` (template, in `sudo`), `aptusr` (uid 999, in `sudo`) |
| Files | `/usr/local/bin/ice.py`, `/usr/local/bin/ice2.py`, `/usr/bin/renicer`, `/usr/bin/resizer`, `/usr/bin/regreat`, `/tmp/poiuytre`, `/tmp/poiuytree`, `/tmp/.isice*` |
| SHA-256 (welcome) | `ice.py` `c72cf5f54d8806ed90ba4d62de621a467da00ef716153ef2d4485ee5a1509048`, `ice2.py` `d18b295830034bc7311d4cc469e37c7a303ae5ecb1a1eb3f77fdf48b25acd34c` |
| Cron | ice every hour; `resizer` 01:15 (root); `renicer` 01:45 (`mother`); `regreat` every hour at :42 |
| Network | `safeupdate.umons`, `10.222.0.86` (HTTPS) |
| SSH | Root key whose comment names a user of another team (free text written by the attacker) |
| Behaviour | Beacon every 3,400 s plus a random 0-400 s, confirmed from the logs (median 58.6 minutes between logins) |

## 11. Lessons

- **A known malware left in place is a door.** Observing the worm from 11-12 gave its server time to install two backdoors (11-19, 11-22). Blocking the command server at once would have prevented both.
- **Check and lock template accounts the day a VM is created.**
- **Logins first, then root commands**: the count of logins shows activity; the sudo log shows what was done, when, and from where.
- **A firewall rule is a measure only when its log is read**: the blocked-packet count explained the extent.
- **Dates and fingerprints rebuild the chain**: identical hashes on four VMs, 32 ms between the backdoor script and the crontab write, an `sshd_config` dated 01:15:01.
