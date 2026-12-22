"""TLS certificate checker: is a server's certificate valid, and for how long?

It makes one normal TLS connection, the same kind a browser makes, and reports
what the certificate says. It sends no other data to the server.
"""

import argparse
import math
import socket
import ssl
import sys
import time
from urllib.parse import urlsplit

DEFAULT_TARGET = "localhost"
DEFAULT_PORT = 443
MAX_NAMES_SHOWN = 5

# OpenSSL verification codes, explained in plain English.
VERIFY_ERRORS = {
    9: "The certificate is not valid yet",
    10: "The certificate has expired",
    18: "The certificate is self-signed, so nobody trusted vouches for it",
    19: "The certificate chain ends in a root that this computer does not trust",
    20: "The issuer is unknown, or the server did not send the full chain",
    21: "The issuer is unknown, or the server did not send the full chain",
    62: "The certificate was issued for a different host name",
    64: "The certificate was issued for a different IP address",
}


def clean(value):
    """Make text from a server safe to print (no terminal control codes)."""
    return "".join(c if c.isprintable() else "?" for c in str(value))


def parse_target(text):
    """Turn 'host', 'host:port', '[ipv6]:port' or an https URL into (host, port)."""
    text = text.strip()
    if "://" in text:
        if not text.lower().startswith("https://"):
            raise ValueError("only https:// addresses can be checked")
    else:
        text = "//" + text
    parts = urlsplit(text)  # raises ValueError for broken IPv6 addresses
    port = parts.port  # raises ValueError if it is not a number from 0 to 65535
    if not parts.hostname:
        raise ValueError("no host name found")
    if port == 0:
        raise ValueError("port must be between 1 and 65535")
    return parts.hostname, port or DEFAULT_PORT


def name_field(name, field):
    """Read one field, such as commonName, from a certificate name."""
    for group in name:
        for key, value in group:
            if key == field:
                return value
    return None


def summarize(cert, now):
    """Pick the useful parts out of the dictionary from getpeercert()."""
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    issuer = cert.get("issuer", ())
    subject = cert.get("subject", ())
    return {
        "subject": name_field(subject, "commonName") or "(none)",
        "issuer": name_field(issuer, "organizationName") or name_field(issuer, "commonName") or "(none)",
        "names": [value for _, value in cert.get("subjectAltName", ())],
        "valid_from": cert["notBefore"],
        "valid_until": cert["notAfter"],
        "days_left": math.floor((expires - now) / 86400),
    }


def explain_verify_error(error):
    known = VERIFY_ERRORS.get(error.verify_code)
    return known or f"The certificate could not be verified: {error.verify_message}"


def make_context(ca_file=None):
    """Full certificate and host name checks, with TLS 1.2 as the minimum."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    return context


def check(host, port, context, timeout=5.0, warn_days=30):
    """Connect once and return a result with status OK, WARNING, BAD or ERROR."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                details = summarize(tls.getpeercert(), time.time())
                details["protocol"] = tls.version()
                details["cipher"] = tls.cipher()[0]
    except ssl.SSLCertVerificationError as error:
        return {"status": "BAD", "message": explain_verify_error(error)}
    except ssl.SSLError as error:
        return {"status": "ERROR", "message": f"TLS handshake failed: {error.reason or error}"}
    except (OSError, UnicodeError) as error:
        return {"status": "ERROR", "message": f"Could not connect: {error}"}

    days = details["days_left"]
    if days < warn_days:
        return {"status": "WARNING", "message": f"The certificate expires in {days} day(s)", **details}
    return {"status": "OK", "message": f"The certificate is valid for {days} more days", **details}


def format_result(host, port, result):
    shown_host = f"[{host}]" if ":" in host else host
    lines = [f"{shown_host}:{port}", f"  {result['status']}: {result['message']}"]
    if "subject" in result:
        names = result["names"]
        shown = ", ".join(names[:MAX_NAMES_SHOWN]) or "(none)"
        if len(names) > MAX_NAMES_SHOWN:
            shown += f" (+{len(names) - MAX_NAMES_SHOWN} more)"
        lines += [
            f"  Issued to:   {result['subject']}",
            f"  Issued by:   {result['issuer']}",
            f"  Valid for:   {shown}",
            f"  Valid from:  {result['valid_from']}",
            f"  Valid until: {result['valid_until']}",
            f"  Connection:  {result['protocol']}, {result['cipher']}",
        ]
    return "\n".join(clean(line) for line in lines)


def exit_code(statuses):
    """0 if all certificates are fine, 1 for a problem, 2 if a check could not be made."""
    if "ERROR" in statuses:
        return 2
    return 0 if all(status == "OK" for status in statuses) else 1


def positive_seconds(text):
    value = float(text)
    if not 0 < value <= 300:
        raise argparse.ArgumentTypeError("must be more than 0 and at most 300")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the TLS certificate of one or more servers.")
    parser.add_argument("targets", nargs="*", default=[DEFAULT_TARGET], metavar="target",
                        help="host, host:port or https URL (default: localhost)")
    parser.add_argument("--warn-days", type=int, default=30,
                        help="warn if fewer than this many days are left (default: 30)")
    parser.add_argument("--timeout", type=positive_seconds, default=5.0,
                        help="seconds to wait for the server (default: 5)")
    parser.add_argument("--ca-file", help="also trust the certificates in this PEM file")
    args = parser.parse_args(argv)

    try:
        context = make_context(args.ca_file)
    except OSError as error:  # ssl.SSLError is a kind of OSError
        parser.error(f"cannot use --ca-file: {error}")

    targets = []
    for text in args.targets:
        try:
            targets.append(parse_target(text))
        except ValueError as error:
            parser.error(f"invalid target {clean(text)!r}: {error}")

    statuses = []
    for host, port in targets:
        result = check(host, port, context, args.timeout, args.warn_days)
        statuses.append(result["status"])
        print(format_result(host, port, result))
    return exit_code(statuses)


if __name__ == "__main__":
    sys.exit(main())
