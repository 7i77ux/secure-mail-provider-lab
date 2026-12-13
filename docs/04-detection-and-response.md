# 04 - Detection and response

## Overview

| Layer | Tool | Where | Sees |
|---|---|---|---|
| Network | Suricata 7 (IDS) | welcome | Packets on the server's interface |
| Hosts | Wazuh 4.14 agents | ns1, welcome | Logs (systemd journal, nginx, Suricata) and file changes |
| Correlation and storage | Wazuh manager, indexer, dashboard | SIEM (LAN) | Everything the agents send, plus its own logs |
| Online mitigation | Wazuh active response | ns1, welcome | Brute force against SMTP submission, IMAP and SSH |
| Perimeter | pfSense | Firewall | Blocked connections (kept locally) |

The two rule systems complement each other: Suricata reads **packets**, Wazuh reads **logs**. A brute force against IMAPS is encrypted, so Suricata cannot see that the passwords are wrong; Dovecot logs the failures, Wazuh reads them and blocks the source.

---

## Suricata (IDS)

| Setting | Value | Why |
|---|---|---|
| Mode | IDS: af-packet on `ens18`, no `copy-mode` | Detection only. In IPS mode a false positive would drop customer mail |
| `HOME_NET` | `[10.4.1.0/24, 10.4.2.0/24]` | Our LAN and DMZ. Other teams, the lab and the attacker's server are external, so "external → home" rules fire on them |
| Rules | ET Open (53,477) + 3 custom | Free, maintained ruleset; custom rules for the attacker's worm |
| Output | `eve.json` (all events), `fast.log` (alerts) | `eve.json` is read by the Wazuh agent |

**Custom rules** (local sid range 1,000,000-1,999,999), in their own file `/etc/suricata/rules/group4-ice.rules` so that `suricata-update` never overwrites them:

```
alert dns $HOME_NET any -> any any (msg:"GROUP4 ice: DNS query safeupdate.umons"; dns.query; content:"safeupdate.umons"; nocase; sid:1004001; rev:1;)
alert tls $HOME_NET any -> any any (msg:"GROUP4 ice: TLS to safeupdate.umons"; tls.sni; content:"safeupdate.umons"; nocase; sid:1004002; rev:1;)
alert ip $HOME_NET any -> 10.222.0.86 any (msg:"GROUP4 ice2: traffic to its server 10.222.0.86"; threshold: type limit, track by_src, count 1, seconds 60; sid:1004003; rev:2;)
```

| sid | Detects |
|---|---|
| 1004001 | A machine of ours **resolving** the command server's name |
| 1004002 | A machine of ours **connecting** to it over TLS (name in the SNI) |
| 1004003 | Any packet to its **address**, even without the name; at most one alert per minute per source |

**Loading them safely** (2026-12-08): rules tested alone first (`suricata -T -S`), the configuration backed up, the file added under `rule-files`, Suricata restarted while waiting for "Engine started" (with automatic rollback on failure), then checked: 53,480 rules (+3), 0 failed, services and connections unchanged. A test DNS query for a name under the command server's domain raised alert 1004001 **one second** later, and the alert reached the SIEM about **16 seconds** after the query. Rules 1004002 and 1004003 could not be tested: their traffic is blocked by the firewall.

**Observed**: an alert every five minutes from the lab's availability checker (`ET INFO User-Agent (python-requests) Inbound to Webserver`): expected and harmless. About 2% of packets dropped by the kernel on a 2 GB VM shared with the mail stack.

---

## Wazuh SIEM

**All-in-one on the SIEM VM** (LAN, `10.4.1.5`): manager (ports 1514 events, 1515 enrolment, 55000 API), filebeat, indexer (OpenSearch, 9200), dashboard (443, reachable from the LAN only).

**Agents** on ns1 (ID 003) and welcome (ID 004). Agents authenticate with a per-agent key, not by address; their traffic is encrypted. The SIEM also monitors itself locally (ID 000).

**What the agents collect** (shared configuration of the `default` group, pushed by the manager):

| Source | Content |
|---|---|
| systemd journal | SSH, sudo, Postfix, Dovecot, BIND |
| `/var/log/suricata/eve.json` | Suricata events (welcome) |
| nginx `access.log`, `error.log` | Web requests and errors |
| File integrity monitoring | `/etc/bind`, `/etc/postfix`, `/etc/dovecot`, `/etc/nginx` and the attacker's persistence paths: `/etc/crontab`, `/usr/bin`, `/usr/local/bin`, `/root/.ssh` (real time on directories, full scan every 5 minutes) |

**Path of a Suricata alert**

```
Suricata (welcome) -> eve.json -> Wazuh agent -> TCP 1514, encrypted, through pfSense
  -> manager: JSON decoder, rule 86601 -> alerts.json -> filebeat -> indexer -> dashboard
```

Rule 86600 recognises any Suricata event; 86601 (level 3) fires on `event_type: alert`; other event types (dns, http, flow) stay at level 0 and are not stored. Every Suricata alert therefore becomes a Wazuh alert of level 3, which is too low for traffic to a command server: a custom Wazuh rule raising it is on the to-do list.

**Storage.** Alerts are written to `/var/ossec/logs/alerts/alerts.json`, compressed every night under `/var/ossec/logs/alerts/<year>/<month>/`, and indexed in one `wazuh-alerts-4.x-<date>` index per day. The files belong to the `wazuh` system user and are not readable by other users; the indexer API requires a login. The SIEM is a separate VM in the LAN with SSH disabled, so a compromised server cannot reach its evidence.

---

## Active response (online mitigation)

When a brute force is detected, the manager orders the agent of the attacked server to drop the source with iptables, and lifts the block after 600 seconds.

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>3357,9750,9751,5712,5720,5763</rules_id>
  <timeout>600</timeout>
</active-response>
```

| Rule | Attack |
|---|---|
| 3357 | Repeated SASL failures on Postfix (submission, 587) |
| 9750, 9751 | Repeated login failures on Dovecot (IMAP, 993) |
| 5712, 5720, 5763 | SSH brute force (unknown users, repeated failures) |

These are frequency rules: they fire after several failures in a short time, so a customer who mistypes a password once is never blocked.

**White list** (never blocked): `127.0.0.1`, `localhost`, `127.0.0.53`, the LAN `10.4.1.0/24`, the DMZ `10.4.2.0/24`, pfSense `10.4.255.1` and the lab gateway `10.4.255.254`. Blocking the gateway by mistake would cut DNS and mail exchange for ten minutes: automatic mitigation must never be able to hit its own infrastructure. Alerts are still raised for white-listed sources.

**Tested** on 2026-12-07: repeated wrong IMAP logins from a client outside the firewall → the source was blocked on welcome and released after 600 s (events 651 and 652 in the dashboard).

---

## Blind spots at the end of the project

| Not covered | Consequence |
|---|---|
| pfSense logs | Blocked connections, scans and rule changes stay on the firewall and rotate every 6-8 hours |
| Clients (no agent) | A compromised client in the LAN could attack the SIEM unnoticed |
| Client outside the firewall | Its traffic passes neither through pfSense nor through Suricata |
| Internal LAN traffic | Suricata runs on welcome and sees only that server's traffic |
| Custom Wazuh rules for the attacker | Logins of the template account and new `sudo` members rely on the generic rules only |

Next steps: pfSense logs to Wazuh by remote syslog, agents on the LAN clients, custom Wazuh rules (logins of the template account, new administrators, changes to the persistence paths) with a high level.
