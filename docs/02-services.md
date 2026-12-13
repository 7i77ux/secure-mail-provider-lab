# 02 - Services

## The path of a mail

**Receiving** (another provider writes to `calogero@group4.umons`)
1. The sending server asks DNS for the **MX** of `group4.umons` → `mail.group4.umons` → `10.4.255.1` (the firewall).
2. It connects to `10.4.255.1:25`; pfSense forwards the connection to welcome.
3. **Postfix** greets without revealing its software, requires `EHLO`, offers STARTTLS with the course certificate.
4. On `RCPT TO`, Postfix asks **MariaDB** whether the address exists and is active: if not, `550`; if yes, it writes the message as the `vmail` user into the recipient's Maildir.

**Reading** (a customer opens Thunderbird)

5. Thunderbird → `10.4.255.1:993` → **Dovecot** (TLS from the first byte) → password checked against the database → mailbox shown.

**Sending** (a customer writes to another provider)

6. Thunderbird → `10.4.255.1:587` → TLS required → login (Postfix asks Dovecot to verify the password) → "does this sender address belong to you?" → accepted.
7. Postfix looks up the recipient's MX and delivers to the other provider's port 25.

Mail exchange in both directions with another provider (Group 9) was verified end to end on 2026-11-25.

---

## DNS: BIND9 on ns1

**Zone `group4.umons`**

```
$TTL 60
@         IN  SOA  ns1.group4.umons. hostmaster.group4.umons. ( <serial> 60 15m 4d 2h )
          IN  NS   ns1.group4.umons.
@         IN  MX   10 mail
ns1       IN  A    10.4.255.1
welcome   IN  A    10.4.255.1
mail      IN  A    10.4.255.1
```

| Choice | Why |
|---|---|
| All names point to `10.4.255.1` | It is the only public address; the firewall forwards each port to the right server |
| `$TTL 60` | After the move behind the firewall, a 2-day TTL kept the old address cached in other resolvers; a short TTL makes changes visible in a minute (to raise once the layout is stable) |
| One name for mail (`mail`), no CNAMEs | MX, certificate and reverse record all use the same name |
| Reverse zone `2.4.10.in-addr.arpa`: `.11` → `mail.group4.umons` | Receiving mail servers check that our address resolves back to the name of our mail server |
| `allow-query { any; }` | Everyone must be able to resolve our names |
| `allow-recursion { localhost; 10.4.0.0/16; }` | Recursion only for our own networks: not an open resolver that could be abused for amplification attacks |
| Forwarder `10.4.255.254` | Names outside our zone are resolved by the lab resolver |
| DNSSEC exception for the lab TLD `umons` | The lab TLD does not exist in the real DNS root, so a validating resolver rejected the other teams' names (and our mail could not find their MX) |
| Zone transfers refused, version hidden | Nobody can download the whole zone or fingerprint the BIND version |

Every change: back up the file, raise the serial, `named-checkzone`, reload, test with `dig`. A single typo drops the whole zone (this happened once, see [09](09-lessons-learned-and-next-steps.md)).

---

## Web portal: nginx on welcome

The portal explains how to become a customer, how to configure a mail client, and lets customers download the course root CA with its SHA-256 fingerprint.

| Layer | Choice | Why |
|---|---|---|
| Content | Written in Markdown, compiled with pandoc into one static HTML file; no external CDN, font or script | The lab is isolated from the Internet; every external resource is also something an attacker could tamper with |
| Port 80 | Only `return 301 https://welcome.group4.umons$request_uri` | Nothing is served in clear |
| Port 443 | TLS 1.2 and 1.3 only, course certificate with its intermediate (full chain) | Clients only need the course root |
| Version | `server_tokens off` | The version of nginx is not disclosed |
| Availability | systemd drop-in `Restart=on-failure`, `RestartSec=5s` | nginx comes back by itself after a crash |
| Registration form | `/register/` only, handed to php-fpm with a **fixed** script path; every other `.php` returns 404; request body limited to 4 KB | Exactly one URL runs code |

**Registration form.** A customer chooses a local password or the single sign-on of the identity provider (Group 7). The account is written with a prepared statement, the password stored as a salted `SHA512-CRYPT` hash with 50,000 rounds, and the account is created **inactive** (`active = 0`): nobody gets a mailbox before an administrator approves it. The database user of the form can only `INSERT` into one table. Missing at the end of the project: security headers, a CSRF token and rate limiting on the form ([09](09-lessons-learned-and-next-steps.md)).

**Why nginx.** It fits the job (a static page and one small PHP form), serves static files with very little memory on a 2 GB VM shared with the whole mail stack, passes PHP to a separate php-fpm process, and keeps its whole configuration in `/etc/nginx` (no `.htaccess` overrides), so exactly which URL runs code is decided in one place. `nginx -t` validates every change before a reload.

---

## Mail: Postfix, Dovecot, MariaDB on welcome

### Ports

| Port | Used by | TLS | Login |
|---|---|---|---|
| 25 | Other mail servers | Opportunistic STARTTLS | No; accepts mail **only for our own users** |
| 587 | Our customers sending mail | **Required** before login | Required; the sender must be the logged-in address |
| 993 | Our customers reading mail | From the first byte (IMAPS) | Required |
| 143 | - | - | Closed: no IMAP in clear |

### Postfix (`main.cf`, main lines)

```
myhostname = mail.group4.umons
mydestination = $myhostname, localhost.$mydomain, localhost
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated reject_unauth_destination
smtpd_banner = $myhostname ESMTP
disable_vrfy_command = yes
smtpd_helo_required = yes
smtpd_client_connection_rate_limit = 30
smtpd_tls_cert_file = /etc/ssl/group4/group4-fullchain.pem
smtpd_tls_key_file = /etc/ssl/group4/group4.key
virtual_mailbox_domains = group4.umons
virtual_mailbox_base = /var/vmail
virtual_mailbox_maps = mysql:/etc/postfix/mysql-virtual-mailbox-maps.cf
virtual_alias_maps = mysql:/etc/postfix/mysql-virtual-alias-maps.cf
virtual_uid_maps = static:5000
virtual_gid_maps = static:5000
smtpd_sasl_type = dovecot
smtpd_sasl_path = private/auth
```

| Setting | Effect |
|---|---|
| `mynetworks` local only + `reject_unauth_destination` | No open relay: on port 25 we accept mail only for `@group4.umons` (relay attempts get a permanent `554`) |
| Banner without software name, VRFY disabled, HELO required | Less information for attackers, no user enumeration, many bots rejected |
| 30 connections per minute per client | Brake on floods and brute force |
| Virtual domain | Mail users live in the database, not in `/etc/passwd` |
| SASL through Dovecot | One component checks every password |

**Submission (`master.cf`)**

```
submission inet n - y - - smtpd
  -o syslog_name=postfix/submission
  -o smtpd_tls_security_level=encrypt
  -o smtpd_sasl_auth_enable=yes
  -o smtpd_sender_login_maps=mysql:/etc/postfix/mysql-virtual-sender-login-maps.cf
  -o smtpd_sender_restrictions=reject_sender_login_mismatch
  -o smtpd_relay_restrictions=permit_sasl_authenticated,reject
```

TLS before login (the password never travels in clear), login required to relay, and a customer can only send with an address their account owns (no phishing in someone else's name).

### Dovecot 2.4

- IMAP only on 993; the plaintext listener on 143 is disabled (`port = 0`).
- Same certificate as Postfix and nginx.
- Users from the database (`passdb sql`, active accounts only); the login is the full address. System logins (PAM) are disabled.
- Mailboxes in `/var/vmail/<domain>/<user>/Maildir`, all owned by `vmail` (uid 5000, no shell).
- An authentication socket (`/var/spool/postfix/private/auth`, mode 0660, owner postfix) lets Postfix verify the passwords of port 587.
- Folders Drafts, Sent, Trash and Junk created and subscribed automatically.

### MariaDB

| Element | Setting |
|---|---|
| Listening | `127.0.0.1:3306` only |
| `virtual_users` | id, email (unique), password (`{SHA512-CRYPT}` hash), active (default 0), created |
| `virtual_aliases` | source → destination (e.g. `postmaster` → the administrator mailbox) |
| User `postfix` | `SELECT` only |
| User `dovecot` | `SELECT` only |
| User `register` (web form) | `INSERT` on `virtual_users` only |
| Lookup files | `/etc/postfix/mysql-virtual-*.cf`, mode 640 `root:postfix` (they contain the database password) |

**Why virtual users.** A stolen mail password opens one mailbox, never a shell on the server; creating an account does not need root. Cost: one more service to protect, and if MariaDB stops nobody can log in (incoming mail is deferred and retried by the sender, not lost).

### Why these components

- **Postfix**: security design (small processes with the least privileges; only the master runs as root; smtpd chrooted) and a simple, checkable configuration (`postconf`, `postfix check`). Alternatives: Exim (one large process, critical remote code execution flaws in 2019), Sendmail (complex configuration).
- **Dovecot**: the standard IMAP server for Postfix; unprivileged login processes, mailbox access only after authentication, SQL users, and it offers its authentication to Postfix.
- **MariaDB**: per-user, per-table privileges for three programs with different needs; default MySQL server in Debian; native drivers in Postfix, Dovecot and PHP. SQLite was rejected because a single file cannot give different rights to different programs.

### Not done

- No SPF, DKIM or DMARC records: other providers did not check them; accepted risk (forged `@group4.umons` mail).
- Mailboxes are stored in clear on disk: root on welcome can read them without leaving a log. Only end-to-end encryption (PGP, S/MIME) would protect the content from the provider itself.
