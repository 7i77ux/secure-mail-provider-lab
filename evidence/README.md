# Evidence

Material captured on the live system during the project. Screenshots were cropped to the relevant output; reports are the raw output of our automated read-only checks, with secrets replaced by `[redacted]`. Nothing here contains a password, a private key or a password hash.

## Screenshots

### Web portal (welcome)

| File | Shows |
|---|---|
| [web-01-site-files.png](screenshots/web-01-site-files.png) | Files of the portal and of the registration form, with owners and permissions |
| [web-02-nginx-sites-enabled.png](screenshots/web-02-nginx-sites-enabled.png) | The two enabled sites: port 80 and port 443 |
| [web-03-nginx-port80-redirect.png](screenshots/web-03-nginx-port80-redirect.png) | Port 80 only redirects to HTTPS (301); `server_tokens off` |
| [web-04-nginx-https-site.png](screenshots/web-04-nginx-https-site.png) | HTTPS site: full-chain certificate, TLS 1.2/1.3, PHP only for the exact URL `/register/`, every other `.php` → 404 |
| [web-05-curl-redirect-301.png](screenshots/web-05-curl-redirect-301.png) | `/register` redirected to `/register/`; server version hidden |
| [web-06-curl-headers-200.png](screenshots/web-06-curl-headers-200.png) | Response headers of the form page |
| [web-07-downloads-and-images.png](screenshots/web-07-downloads-and-images.png) | Files offered to customers: the mail-client extension for single sign-on and the guide images |
| [web-08-nginx-conf-1.png](screenshots/web-08-nginx-conf-1.png), [web-09](screenshots/web-09-nginx-conf-2.png), [web-10](screenshots/web-10-nginx-conf-3.png) | Global nginx configuration: unprivileged workers, version hidden, TLS 1.2/1.3, mail proxy disabled |
| [web-11-access-log.png](screenshots/web-11-access-log.png) | Access log: the lab's availability checker every five minutes (301 on HTTP, then 200 on HTTPS); real client addresses visible through the port forward |

### Intrusion detection (Suricata on welcome)

| File | Shows |
|---|---|
| [ids-01-suricata-service.png](screenshots/ids-01-suricata-service.png) | Service running in af-packet mode |
| [ids-02-suricata-config.png](screenshots/ids-02-suricata-config.png) | `HOME_NET` (LAN and DMZ), interface, rule path |
| [ids-03-rules-loaded.png](screenshots/ids-03-rules-loaded.png) | 53,477 ET Open rules loaded, 0 failed |
| [ids-04-custom-rules-load-1.png](screenshots/ids-04-custom-rules-load-1.png) | Loading the custom rules: state before, rule file written and tested alone, configuration backed up |
| [ids-05-custom-rules-load-2.png](screenshots/ids-05-custom-rules-load-2.png) | Restart with rollback ready; tests |
| [ids-06-custom-rules-load-3.png](screenshots/ids-06-custom-rules-load-3.png) | 53,480 rules (+3), test alert 1004001 one second after the DNS query, services and connections unchanged |

### SIEM (Wazuh)

| File | Shows |
|---|---|
| [siem-01-suricata-alert-in-wazuh.png](screenshots/siem-01-suricata-alert-in-wazuh.png) | The test alert 1004001 received by the manager as rule 86601, about 16 s after the event |
| [siem-02-wazuh-services.png](screenshots/siem-02-wazuh-services.png) | Manager, indexer, dashboard and filebeat active |
| [siem-03-wazuh-agents.png](screenshots/siem-03-wazuh-agents.png) | Agents of ns1 and welcome active |
| [siem-04-agent-config.png](screenshots/siem-04-agent-config.png) | Shared agent configuration: journal, Suricata, nginx, file integrity of the persistence paths |
| [siem-05-dashboard-overview.png](screenshots/siem-05-dashboard-overview.png) | Dashboard: agents and alerts of the last 24 hours by severity |
| [siem-06-dashboard-suricata-alerts.png](screenshots/siem-06-dashboard-suricata-alerts.png) | Suricata alerts of the week in the dashboard |
| [siem-07-active-response.png](screenshots/siem-07-active-response.png) | Active response: `firewall-drop` on the six brute-force rules, 600 s |
| [siem-08-white-list.png](screenshots/siem-08-white-list.png) | Addresses never blocked: local, LAN, DMZ, firewall, lab gateway |

### Incident response (welcome, after the cleaning)

| File | Shows |
|---|---|
| [ir-01-admin-accounts.png](screenshots/ir-01-admin-accounts.png) | Only our administrator left in `sudo` |
| [ir-02-mother-locked.png](screenshots/ir-02-mother-locked.png) | Template account `mother` locked (`L`); password unchanged since the templates were built |
| [ir-03-mother-expired.png](screenshots/ir-03-mother-expired.png) | `mother` expired on 1970-01-02: refused even with an SSH key |
| [ir-04-mother-ssh-logins.png](screenshots/ir-04-mother-ssh-logins.png) | SSH journal: hundreds of sub-second password logins of `mother` from ns1, the worm moving laterally; 334 between 12-02 and the cleaning |

## Check reports

Raw output of our read-only checks. Tags in square brackets (`[D08]`, `[W9]`, `[10.11]`) refer to the decision log, the weakness list and the procedures of our internal documentation; `OPEN` marks a weakness known at that date. The two regression tests are snapshots taken **before** the incident response, so they still show the attacker's account and the worm.

| File | Content |
|---|---|
| [2026-11-16-suricata-check.txt](check-reports/2026-11-16-suricata-check.txt) | Suricata after installation: packages, configuration, 53,477 rules, capture, first live alerts |
| [2026-11-16-worm-beacon-timing.txt](check-reports/2026-11-16-worm-beacon-timing.txt) | Timing analysis of the worm from the SSH and sudo logs: one round about every hour (3,400 s + random 0-400 s), sources, installation times, unknown hosts identified by MAC address |
| [2026-11-18-regression-test-ns1.txt](check-reports/2026-11-18-regression-test-ns1.txt) | Regression test of ns1: every documented setting checked (OK, FAIL, NEW, OPEN) |
| [2026-11-23-regression-test-welcome.txt](check-reports/2026-11-23-regression-test-welcome.txt) | Regression test of welcome: network, accounts, the attacker's account under observation, hardening, web, mail, TLS, DNS seen from outside; 100 OK, 2 FAIL |
