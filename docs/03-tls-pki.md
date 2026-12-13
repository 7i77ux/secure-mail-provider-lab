# 03 - TLS and PKI

## Summary

- **One certificate** for every service: HTTPS (443), SMTP (25, STARTTLS), submission (587, STARTTLS required) and IMAPS (993).
- **Multi-SAN**: `welcome.group4.umons` and `mail.group4.umons`, the two names served by the same machine.
- **RSA 3072-bit** key generated on the server; only the signing request ever left it.
- Signed by the **course CA**; customers trust it after importing the course root, which the portal offers with its SHA-256 fingerprint.

## Chain of trust

```
Simply The Best               root CA       EC P-521   2026-11-10 -> 2046-11-05   CA:TRUE
 '- Simply The Best, Really   intermediate  EC P-521   2026-11-10 -> 2036-11-07   CA:TRUE, pathlen:0
     '- welcome.group4.umons  our server    RSA 3072   2026-11-18 -> 2027-11-18   CA:FALSE
```

- Clients hold only the root. They verify root → intermediate → our certificate, then the name (SAN), the dates and the allowed usage.
- Our servers therefore send the **full chain** (our certificate followed by the intermediate).
- `pathlen:0`: the intermediate can sign server certificates but not other CAs. The root key stays offline; if the intermediate were compromised, only it would be revoked, and the root installed on every client would stay valid.

## Our certificate

| Field | Value |
|---|---|
| Serial | `0x10000D` |
| Signature | `ecdsa-with-SHA512` (the CA has an EC key) |
| Issuer | `CN=Simply The Best, Really` (course intermediate) |
| Validity | 2026-11-18 → 2027-11-18 |
| Subject | `C=BE, ST=Hainaut, O=Group4, OU=CyberDefense, CN=welcome.group4.umons` |
| Public key | RSA 3072 (about 128-bit security, recommended beyond 2030) |
| Basic constraints | `CA:FALSE` |
| Key usage | Digital Signature, Key Encipherment |
| Extended key usage | TLS Web Server Authentication only |
| Subject Alternative Name | `DNS:welcome.group4.umons, DNS:mail.group4.umons` |

The certificate carries no revocation point (no CRL, no OCSP): if the key were stolen, clients could not learn it. This is a property of the course CA.

## Files on the server (`/etc/ssl/group4/`)

| File | Content | Secret |
|---|---|---|
| `group4.key` | Private key | **Yes**: mode 600, root only, never leaves the server |
| `group4.csr` | Signing request: public key and names, signed with the private key | No |
| `group4.crt` | Certificate signed by the CA | No |
| `group4-fullchain.pem` | Certificate + intermediate, what the services present | No |

## How it was obtained

1. Key and request generated on the server, with both names in the request:

   ```
   openssl req -new -newkey rsa:3072 -nodes -keyout /etc/ssl/group4/group4.key \
     -out /etc/ssl/group4/group4.csr \
     -subj "/C=BE/ST=Hainaut/O=Group4/OU=CyberDefense/CN=welcome.group4.umons" \
     -addext "subjectAltName=DNS:welcome.group4.umons,DNS:mail.group4.umons"
   ```

2. Only the request was sent to the CA, asking to keep the SAN extension (certificates of other teams had come back without names).
3. Checks on the returned certificate before installing it: issuer, dates, `openssl verify` against the course chain, the SAN, and the same public key as our private key (identical SHA-256 of the two public keys).
4. Installation in nginx (`ssl_certificate` + `ssl_certificate_key`), Postfix (`smtpd_tls_cert_file` + `smtpd_tls_key_file`) and Dovecot (`ssl_server_cert_file` + `ssl_server_key_file`), each followed by a configuration test before the reload, and a TLS handshake test per port.

## Verification

```
# HTTPS and IMAPS: TLS from the first byte
for p in 443 993; do
  openssl s_client -connect 127.0.0.1:$p -servername welcome.group4.umons \
    -CAfile course-root-ca.pem </dev/null 2>/dev/null | grep 'Verify return code'
done
# SMTP and submission: STARTTLS
for p in 25 587; do
  openssl s_client -starttls smtp -connect 127.0.0.1:$p \
    -CAfile course-root-ca.pem </dev/null 2>/dev/null | grep 'Verify return code'
done
```

Expected on every port: `Verify return code: 0 (ok)`.

## Renewal

Before 2027-11-18: new request (ideally with a new key), signed by the CA, then the same installation and tests on the three services.
