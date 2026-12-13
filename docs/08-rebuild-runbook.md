# 08 - Rebuild runbook

How to rebuild the environment from zero, in order. Configuration contents are in [02](02-services.md), [03](03-tls-pki.md) and [04](04-detection-and-response.md); checks after each step are in [07](07-verification-guide.md).

**Rules for every step:** snapshot the VM before changing it; back up a file before editing it; test the configuration before restarting the service (`named-checkconf`, `nginx -t`, `postfix check`, `doveconf -n`, `sshd -t`, `suricata -T`); never restart a service whose configuration does not load.

## 0. Prerequisites

| Item | Used here |
|---|---|
| Hypervisor | Proxmox VE (UMONS cluster), quota 16 vCPU, 24 GB RAM, 200 GB disk |
| Address space | **one /16** (`10.4.0.0/16`): WAN segment shared with the lab (`10.4.255.0/24`, gateway and resolver `.254`), DMZ `10.4.2.0/24`, LAN `10.4.1.0/24` |
| Bridges | one on the lab side (`vnet4`), two internal (`vnet4i1` DMZ, `vnet4i2` LAN) |
| Templates | Debian 13, Ubuntu 26.04, pfSense 2.7.2 |
| Certificate authority | The course CA; any internal CA works for a reproduction |
| Outbound access | HTTPS to the package repositories (Debian, Ubuntu, Wazuh) |

Before using any VM built from a template: list the accounts and the members of `sudo` (`getent group sudo`, `awk -F: '$3>=1000' /etc/passwd`) and lock anything you did not create. The incident of this project started from an administrator account shipped in the templates.

## 1. Firewall (pfSense)

1. VM with three network cards: lab bridge (WAN, `vtnet0`), DMZ bridge (`vtnet1`, OPT1), LAN bridge (`vtnet2`).
2. Change the default administrator password before connecting the WAN.
3. Interfaces: WAN `10.4.255.1/24`, gateway `10.4.255.254`; DMZ `10.4.2.1/24`; LAN `10.4.1.1/24` with DHCP `10.4.1.10-50`. On the WAN, untick *Block private networks* and *Block bogon networks* (the other teams use `10.X` addresses).
4. *Firewall → NAT → Port Forward*: 53 (UDP/TCP) → `10.4.2.10`; 80, 443, 25, 587, 993 → `10.4.2.11`, each with its associated filter rule. Do not forward 22.
5. DMZ rules, top to bottom: block to the attacker's command server (here `10.222.0.86`), block outgoing SSH, allow ns1 and welcome to `10.4.1.5` on TCP 1514-1515, allow everything except the LAN.
6. *System → Advanced → Firewall & NAT*: NAT reflection (pure NAT).

## 2. DNS server (ns1, DMZ `10.4.2.10`)

1. Static address with one tool only (NetworkManager): `10.4.2.10/24`, gateway `10.4.2.1`, DNS `127.0.0.1` then `10.4.255.254`. Hostname `ns1`.
2. `apt install bind9`; zones `group4.umons` and `2.4.10.in-addr.arpa` declared in `named.conf.local`; zone files as in [02](02-services.md).
3. `named.conf.options`: forwarder `10.4.255.254`, `allow-query { any; }`, `allow-recursion` and `allow-query-cache { localhost; 10.4.0.0/16; }`, DNSSEC exception for the lab TLD, version hidden, zone transfers refused.
4. `named-checkconf -z`, then `systemctl reload named`. Tell the lab resolver that `group4.umons` is served at `10.4.255.1`.

## 3. Web server (welcome, DMZ `10.4.2.11`)

1. Static address `10.4.2.11/24`, gateway `10.4.2.1`, DNS the lab resolver; hostname `welcome`.
2. `apt install nginx pandoc`; generate the page: `pandoc index.md -s -o /var/www/welcome/index.html`; site on port 80 with `server_name welcome.group4.umons` and `server_tokens off`; remove the default site.
3. Restart after a crash: `/etc/systemd/system/nginx.service.d/restart.conf` with `Restart=on-failure` and `RestartSec=5s`; `systemctl daemon-reload`, `systemctl enable nginx`.

## 4. Certificate

1. Key and request on welcome ([03](03-tls-pki.md)); send only the request to the CA.
2. Check the returned certificate (issuer, dates, SAN, same public key), build the full chain (certificate + intermediate) in `/etc/ssl/group4/`.
3. HTTPS site on 443 with TLS 1.2/1.3; the port 80 site reduced to `return 301 https://welcome.group4.umons$request_uri;`.

## 5. Mail (welcome)

1. `apt install postfix dovecot-imapd mariadb-server postfix-mysql dovecot-mysql`; check that MariaDB listens on `127.0.0.1:3306` only.
2. Mailbox owner: `groupadd -g 5000 vmail && useradd -g vmail -u 5000 -d /var/vmail -m -s /usr/sbin/nologin vmail`.
3. Database `mailserver` with the tables `virtual_users` and `virtual_aliases`; database users `postfix` and `dovecot` (`SELECT`), `register` (`INSERT` on `virtual_users` only); their passwords in files readable by root only.
4. Accounts: hash with `doveadm pw -s SHA512-CRYPT`, insert with `active = 1`.
5. Dovecot: disable system authentication, SQL `passdb`/`userdb` (active users only), `mail_home = /var/vmail/%{user | domain}/%{user | username}`, Maildir, `vmail` as owner; close 143; certificate on 993; authentication socket for Postfix.
6. Postfix: virtual domain and lookups ([02](02-services.md)), `mynetworks` local only, `reject_unauth_destination`, banner, VRFY off, HELO required, rate limit, certificate; `postfix check`, reload.
7. Submission: service `submission` in `master.cf` with its six rules; pfSense forward of 587.
8. Tests: relay refused on 25, delivery to a local mailbox, login and sending on 587, reading on 993; then one exchange in both directions with another provider.

## 6. Intrusion detection (welcome)

1. `apt install suricata suricata-update jq`.
2. `suricata.yaml`: `HOME_NET: "[10.4.1.0/24, 10.4.2.0/24]"`, af-packet on the server's interface without `copy-mode` (IDS), `default-rule-path: /var/lib/suricata/rules`.
3. `suricata-update`; custom rules in `/etc/suricata/rules/group4-ice.rules`, added under `rule-files`.
4. Test the rule file alone (`suricata -T -c /etc/suricata/suricata.yaml -S <file>`), then the whole configuration (`suricata -T`), then `systemctl enable --now suricata` and wait for "Engine started".

## 7. SIEM (LAN `10.4.1.5`)

1. Ubuntu VM in the LAN: 4 vCPU, 8 GB of RAM, one 60 GB disk; at least 12 GB free on `/` before installing (the installer rolls back when the disk fills).
2. Wazuh all-in-one assistant (manager, indexer, dashboard):

   ```
   curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
   sha256sum wazuh-install.sh        # compare before running
   bash wazuh-install.sh -a
   ```

   Keep the generated credentials archive readable by root only; disable the Wazuh repository afterwards so an unplanned upgrade cannot break the stack.
3. Dashboard from the LAN only; SSH disabled on the SIEM.

## 8. Agents, file integrity, active response

1. On ns1 and welcome, install the agent pointing to the manager (same or older version than the manager):

   ```
   WAZUH_MANAGER="10.4.1.5" apt-get install wazuh-agent
   systemctl daemon-reload && systemctl enable --now wazuh-agent
   ```

   (after adding the Wazuh package repository and its signing key).
2. Shared configuration of the `default` group on the manager (`/var/ossec/etc/shared/default/agent.conf`): systemd journal, `eve.json`, nginx logs, file integrity on the service configurations and the persistence paths ([04](04-detection-and-response.md)).
3. Manager `ossec.conf`: the `active-response` block (`firewall-drop`, `local`, the six brute-force rules, 600 s) and the `white_list` entries; restart the manager.
4. Tests: [07](07-verification-guide.md), sections 6 and 7.
