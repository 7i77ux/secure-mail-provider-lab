# 09 - Lessons learned and next steps

## Operational incidents

Besides the attack ([05](05-incident-report.md)), four incidents came from our own changes. Each got a short post-mortem.

| Date | Incident | Root cause | Lesson |
|---|---|---|---|
| 2026-11-10 | Whole DNS zone not loaded: no name resolved (SERVFAIL) | One typo in the zone file (`CNNAME`); BIND drops the entire zone for one bad line | Always `named-checkzone` before a reload; a missing `aa` flag in `dig` means the zone is not loaded |
| 2026-11-10 | A deployment script ran on the wrong VM | Both VMs still had the template hostname, so the prompts looked identical | Distinct hostnames first; scripts check the machine they run on and refuse the wrong one |
| 2026-11-18 | Portal unreachable by name after the move behind the firewall | The lab resolver kept the old address for the zone's 2-day TTL | Lower the TTL days before an address change (now 60 s); check the public view after every change |
| 2026-11-18/19 | Mail stopped for about 24 hours | A configuration change applied by hand and left half done; a later certificate step restarted Dovecot, which could no longer load its configuration | One way to change a service, completed in one session, snapshot first; test the configuration before every restart, never restart a service whose configuration does not load; one person at a time on a VM. No mail was lost: senders retry after a temporary error |

## What the project taught

1. **Check what you did not build.** The attack came through the VM templates: an administrator account shipped with them. Accounts and `sudo` members are now the first check on any new machine.
2. **Contain early.** Observing a known malware instead of removing it gave its server time to install two backdoors, seven and ten days after we identified it. Blocking the command server worked immediately and completely: the firewall log showed 11,279 blocked attempts and none passed.
3. **Egress control matters as much as ingress.** The single outbound rule to the command server decided the extent of the incident: the only machine without it received the destructive order.
4. **Evidence before action.** Read-only commands, hashes, snapshots with memory, quarantine instead of deletion: the cleaning could be done fast because nothing had to be guessed afterwards.
5. **Read the logs you collect.** A firewall rule becomes a measure only when its log is read; a SIEM is useful only with rules at the right level (Suricata alerts arrive at level 3, too low for command-and-control traffic).
6. **Automation needs guard rails.** Every change procedure shows the current state, the reason and the exact command, asks for confirmation, backs up first and verifies after. The worst outage of the project came from the one change made without this structure.
7. **Automatic mitigation must not hit its own infrastructure.** The active-response white list keeps our networks and the lab gateway from ever being blocked.
8. **Regulation is part of incident response.** Under NIS2 the question is whether an incident *could* cause serious damage, not only whether it did; an early warning costs little.

## Next steps

| Priority | Action | Why |
|---|---|---|
| 1 | Host firewall on every machine | Stop lateral movement inside a segment (the worm moved from ns1 to welcome over SSH) |
| 2 | Allow-list the outgoing traffic of the DMZ | Today only the command server and SSH are blocked |
| 3 | Send pfSense logs to Wazuh (remote syslog) and add agents on the LAN clients | Remove the largest blind spots |
| 4 | Custom Wazuh rules with a high level: logins of template accounts, new administrators, changes to the persistence paths, Suricata alerts on the command server | Turn the incident's indicators into immediate alerts |
| 5 | Application-level filtering in front of the web form (rate limiting, security headers, CSRF token) and a layer-4 firewall policy review | Close the gaps of the registration form |
| 6 | Single sign-on with the identity provider and file storage with the file provider of the partner teams | Complete the integration with the partner providers |
| 7 | Automatic security updates; rotation of every credential exposed during the project; a configuration backup outside the hypervisor | Reduce the remaining high risks of the EBIOS analysis |
| 8 | SPF, DKIM and DMARC records | Make forged `@group4.umons` mail detectable by receivers |
