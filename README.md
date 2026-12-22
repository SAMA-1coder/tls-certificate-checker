# TLS Certificate Checker

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)

A small Python tool that checks the **TLS certificate** of a server, the thing behind the padlock in your browser. It tells you whether the certificate can be trusted, who issued it, which names it covers and how many days are left before it expires.

Expired certificates are a common cause of website outages, and certificate errors can be a sign that someone is intercepting a connection. This tool explains both in plain English.

## What it checks

| Status | Meaning |
| --- | --- |
| `OK` | Trusted, matches the host name, and not close to expiry |
| `WARNING` | Trusted, but expires in fewer than 30 days (change with `--warn-days`) |
| `BAD` | Failed verification: expired, not valid yet, self-signed, unknown issuer or wrong host name |
| `ERROR` | The check could not be made, for example because nothing answered |

## How to run

Python 3.10 or newer, no extra packages.

```
python tls_certificate_checker.py
python tls_certificate_checker.py example.com
python tls_certificate_checker.py example.com localhost:8443 --warn-days 14
python tls_certificate_checker.py localhost:8443 --ca-file my-test-ca.pem
```

With no target it checks `localhost`, your own machine. `--ca-file` also trusts a certificate of your own, which is useful for a home lab. `--timeout` sets how many seconds to wait.

The exit code is `0` if every certificate is OK, `1` if any has a problem and `2` if a check could not be made, so you can use it in a scheduled job.

**Only check servers you own or have permission to test.** The tool makes one ordinary connection per target, like a browser visit, and sends nothing after the TLS handshake.

## Example output

Real output from three runs. [badssl.com](https://badssl.com) is a public site made for testing certificate errors.

```
$ python tls_certificate_checker.py example.com
example.com:443
  OK: The certificate is valid for 62 more days
  Issued to:   example.com
  Issued by:   SSL Corporation
  Valid for:   example.com, *.example.com
  Valid from:  Nov 24 23:48:34 2026 GMT
  Valid until: Feb 22 23:53:08 2027 GMT
  Connection:  TLSv1.3, TLS_AES_256_GCM_SHA384

$ python tls_certificate_checker.py --timeout 20 self-signed.badssl.com
self-signed.badssl.com:443
  BAD: The certificate is self-signed, so nobody trusted vouches for it

$ python tls_certificate_checker.py --timeout 20 wrong.host.badssl.com
wrong.host.badssl.com:443
  BAD: The certificate was issued for a different host name
```

## Limits

- For a `BAD` certificate it shows the reason but not the other details, because Python's standard library only decodes certificates that pass verification.
- It does not check whether a certificate has been revoked.
- It needs TLS 1.2 or newer. An older server shows up as `ERROR`.
- A valid certificate only proves you reached the named host. Phishing sites have valid certificates too.
- Results depend on the trusted issuers installed on your computer.

## Run the tests

```
python -m unittest -v
```

The live tests start a small server on `127.0.0.1` with a throwaway certificate, so they never use the internet. They need the `openssl` command and are skipped without it. The same tests run on GitHub Actions for Python 3.10 and 3.13.
