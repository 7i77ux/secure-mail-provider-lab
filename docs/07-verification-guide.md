# 07 - Verification guide

How to check, service by service, that the system is in the documented state. Every command is read-only unless marked otherwise. Run them as root or with `sudo`. Addresses are those of the lab ([01](01-architecture.md)).

---

## 1. Firewall and segmentation

**Exposed ports, from a machine on the lab network (outside our firewall)**
```
for p in 53 80 443 25 587 993 22; do nc -z -w 3 10.4.255.1 $p && echo "$p open" || echo "$p closed"; done
```
Expected: 53, 80, 443, 25, 587, 993 open; **22 closed** (SSH is not forwarded).

**The DMZ cannot reach the LAN (from welcome)**
```
curl -sk -m 5 -o /dev/null -w '%{http_code}\n' https://10.4.1.5
```
Expected: `000` after the timeout: the SIEM dashboard is unreachable from the DMZ.

**The worm's command server is blocked** (pfSense web interface, from the LAN): *Status → System Logs → Firewall*, filter on destination `10.222.0.86`. Expected: only blocked entries, none passed.

**No remote shell on the firewall** (pfSense console, shell option)
```
sockstat -4 -l | grep -E ':22 |:80 |:443 '
grep -E 'sh$' /etc/passwd
```
Expected: nothing on 22, only the web interface on 80/443; `root` is the only account with a shell.

---

## 2. DNS (any machine)

```
dig @10.4.255.1 group4.umons MX +short
```
Expected: `10 mail.group4.umons.`

```
dig @10.4.255.1 mail.group4.umons +noall +comments +answer
```
Expected: flag `aa` (authoritative answer) and `mail.group4.umons. 60 IN A 10.4.255.1`.

```
dig @10.4.255.1 -x 10.4.2.11 +short
```
Expected: `mail.group4.umons.` (the reverse record mail servers check).

```
dig @10.4.255.1 group4.umons AXFR
dig @10.4.255.1 version.bind chaos txt +short
```
Expected: `Transfer failed.` and no version string.

**Recursion is not open**, from a host outside `10.4.0.0/16`:
```
dig @10.4.255.1 debian.org +noall +comments | grep status
```
Expected: `status: REFUSED`. From our own networks the same query is answered.

**Configuration valid** (on ns1)
```
named-checkconf -z
```
Expected: both zones (`group4.umons`, `2.4.10.in-addr.arpa`) loaded, no error.

---

## 3. Web portal

```
curl -sI http://welcome.group4.umons | head -3
```
Expected: `301 Moved Permanently` and `Location: https://welcome.group4.umons/`.

```
curl -skI https://welcome.group4.umons/register/
```
Expected: `200 OK` and `Server: nginx` **without** a version number.

```
curl -sk -o /dev/null -w '%{http_code}\n' https://welcome.group4.umons/register/index.php
```
Expected: `404`: PHP runs only for the exact URL `/register/`.

**On welcome**
```
nginx -t
systemctl show nginx -p Restart -p RestartUSec
```
Expected: `syntax is ok` / `test is successful`; `Restart=on-failure`, `RestartUSec=5s`.

---

## 4. TLS

**Every port presents a certificate that the course root validates** (on welcome)
```
for p in 443 993; do openssl s_client -connect 127.0.0.1:$p -servername welcome.group4.umons -CAfile course-root-ca.pem </dev/null 2>/dev/null | grep 'Verify return code'; done
for p in 25 587; do openssl s_client -starttls smtp -connect 127.0.0.1:$p -CAfile course-root-ca.pem </dev/null 2>/dev/null | grep 'Verify return code'; done
```
Expected: `Verify return code: 0 (ok)` four times.

**Names, dates, issuer; key protected**
```
openssl x509 -in /etc/ssl/group4/group4.crt -noout -subject -issuer -dates -ext subjectAltName
stat -c '%a %U' /etc/ssl/group4/group4.key
```
Expected: SAN `welcome.group4.umons, mail.group4.umons`, issuer the course intermediate, valid until 2027-11-18; key `600 root`.

---

## 5. Mail

**Listening ports** (on welcome)
```
ss -tln | grep -E ':(25|587|993|143|3306) '
```
Expected: 25, 587 and 993 on all addresses; 3306 on `127.0.0.1` only; **no 143**.

**Greeting without software name** (from outside)
```
printf 'QUIT\r\n' | nc -w 3 10.4.255.1 25 | head -1
```
Expected: `220 mail.group4.umons ESMTP`.

**No open relay** (from outside; `swaks` is a standard SMTP test tool)
```
swaks --server 10.4.255.1:25 --from test@example.org --to someone@example.org
```
Expected: `554 5.7.1 ... Relay access denied`.

**Submission refuses to relay without login** (on welcome)
```
swaks --server 127.0.0.1:587 --tls --to someone@example.org
```
Expected: `554 5.7.1 ... Relay access denied`.

**Hardening settings and the submission rules**
```
postconf -n | grep -E 'mynetworks|relay_restrictions|banner|vrfy|helo_required|rate_limit'
postconf -P | grep '^submission'
```
Expected: the values of [02](02-services.md); six `submission/inet/...` rules (TLS required, SASL, sender login check, relay only after login).

**Lookups in the database**
```
postmap -q calogero@group4.umons mysql:/etc/postfix/mysql-virtual-mailbox-maps.cf
postmap -q postmaster@group4.umons mysql:/etc/postfix/mysql-virtual-alias-maps.cf
stat -c '%a %U:%G %n' /etc/postfix/mysql-virtual-*.cf
```
Expected: `group4.umons/calogero/Maildir/`; the administrator mailbox for `postmaster`; files `640 root:postfix`.

**Dovecot**
```
doveconf -n > /dev/null && echo OK
doveadm user calogero@group4.umons
doveadm auth test user
```
Expected: `OK`; `home /var/vmail/group4.umons/calogero`; `auth failed` (system accounts cannot log in to mail).

**Database privileges and mailbox ownership**
```
mariadb -e "SHOW GRANTS FOR 'register'@'127.0.0.1'"
getent passwd vmail
```
Expected: only `INSERT` on `mailserver.virtual_users`; `vmail` with uid 5000 and shell `/usr/sbin/nologin`.

---

## 6. Suricata (welcome)

```
systemctl is-active suricata
grep 'successfully loaded' /var/log/suricata/suricata.log | tail -1
grep -E 'capture.kernel_(packets|drops)' /var/log/suricata/stats.log | tail -2
```
Expected: `active`; `53480 rules successfully loaded, 0 rules failed`; kernel drops a small fraction of the packets (about 2%).

**Custom rules fire** (sends one DNS query for a name that does not exist)
```
dig +short check$(date +%s).safeupdate.umons
tail -1 /var/log/suricata/fast.log
```
Expected: `[1:1004001:1] GROUP4 ice: DNS query safeupdate.umons` within a second.

---

## 7. Wazuh (SIEM and agents)

**On the SIEM**
```
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
/var/ossec/bin/agent_control -l
grep -c 1004001 /var/ossec/logs/alerts/alerts.json
grep -n -A6 '<active-response>' /var/ossec/etc/ossec.conf
grep -n 'white_list' /var/ossec/etc/ossec.conf
```
Expected: `active` four times; agents `ns1` and `welcome` **Active**; at least one alert after the Suricata test above; the active response block of [04](04-detection-and-response.md) and the white list.

**On ns1 and welcome**
```
systemctl is-active wazuh-agent
ss -tnp | grep ':1514'
```
Expected: `active`; an established connection to `10.4.1.5:1514`.

**In the dashboard** (from the LAN, *Threat Hunting → Events*): `rule.id:86601` (Suricata alerts), `data.alert.signature_id:1004001` (our rule), `rule.level >= 12` (high-severity alerts). Search by field, and check the time range.

**File integrity** (creates and removes one empty file)
```
touch /usr/local/bin/fim-test; sleep 10; rm /usr/local/bin/fim-test
```
Expected: "File added" and "File deleted" alerts for the agent within seconds.

---

## 8. Incident hygiene (any VM)

```
getent group sudo
passwd -S mother; chage -l mother | grep 'Account expires'
id aptusr
grep -nE 'ice|renicer|resizer|regreat' /etc/crontab
ls -la /root/.ssh
pgrep -af 'ice2?\.py'
journalctl -u ssh --since -24h | grep -ci 'accepted password for mother'
sshd -T | grep -E 'permitrootlogin|usepam'
```
Expected:
- only our administrator in `sudo`;
- `mother L …` (locked) and `Account expires: Jan 02, 1970` (expired: refused even with an SSH key);
- `no such user` for `aptusr`;
- no cron line of the worm;
- no unknown key for root;
- no worm process;
- `0` logins of `mother` (note `grep -i`: the journal writes "Accepted" with a capital A, a case-sensitive search silently returns 0);
- `permitrootlogin no`, `usepam yes`.
