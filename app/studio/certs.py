"""Shared wizard certificate validation.

ONE validator for every certificate a wizard can reference — stored
(certificate_ref), pasted content (certificate + certificate_key) or
server-side paths (certificate_path + certificate_key_path). Same rules the
sing-box driver pioneered: real PEM parse, key/cert public-key
match, expiry surfaced loudly. xray previously trusted uploads blindly;
both drivers now share this module instead of diverging.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import serialization


class CertificateError(ValueError):
    """A wizard certificate failed validation — message is operator-ready."""


def validate_pem_pair(cert_pem, key_pem, *, context: str) -> x509.Certificate:
    """Parse + cross-check a PEM certificate/private-key pair.

    Returns the parsed certificate on success; raises CertificateError with
    a precise reason otherwise (never a bare cryptography traceback at the
    operator).
    """
    cert_raw = cert_pem.encode() if isinstance(cert_pem, str) else bytes(cert_pem)
    key_raw = key_pem.encode() if isinstance(key_pem, str) else bytes(key_pem)
    try:
        cert = x509.load_pem_x509_certificate(cert_raw)
    except ValueError as exc:
        raise CertificateError(f"{context}: certificate is not a valid PEM ({exc})") from exc
    try:
        key = serialization.load_pem_private_key(key_raw, password=None)
    except ValueError as exc:
        raise CertificateError(
            f"{context}: private key is not a valid unencrypted PEM ({exc})") from exc
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise CertificateError(f"{context}: certificate and private key do NOT match")
    days = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
    if days <= 0:
        raise CertificateError(f"{context}: certificate is EXPIRED")
    return cert


def validate_pem_pair_paths(cert_path: str, key_path: str, *,
                            context: str) -> x509.Certificate:
    """Mode B (path) of the wizard certificate contract:
    the operator points at PEM files on the PANEL HOST (inside the panel
    container that is the same filesystem the cores see); the pair must
    exist, be readable, and pass :func:`validate_pem_pair`."""
    if not cert_path or not key_path:
        raise CertificateError(
            f"{context}: certificate path AND private-key path are required together")
    cert_file, key_file = Path(cert_path), Path(key_path)
    for p, what in ((cert_file, "certificate"), (key_file, "private key")):
        if not p.is_file():
            raise CertificateError(f"{context}: {what} file not found: {p}")
    try:
        cert_raw = cert_file.read_bytes()
        key_raw = key_file.read_bytes()
    except OSError as exc:
        raise CertificateError(f"{context}: cannot read the certificate files: {exc}") from exc
    return validate_pem_pair(cert_raw, key_raw, context=context)


def certificate_covers_hostname(cert: x509.Certificate, hostname: str) -> bool:
    """Return whether a parsed certificate identifies ``hostname``.

    DNS names use SAN first (with the usual single-label wildcard rule); IP
    literals must use an iPAddress SAN, never a CN string.  This is the same
    identity contract as the managed-certificate registry, but works for an
    inline PEM pair before it is materialized to disk.
    """
    wanted = str(hostname or "").strip().rstrip(".")
    if not wanted:
        return False
    try:
        wanted_ip = ipaddress.ip_address(wanted)
    except ValueError:
        wanted_ip = None
    dns_names: list[str] = []
    ip_names: list[str] = []
    san_present = False
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        san_present = True
        dns_names = list(san.get_values_for_type(x509.DNSName))
        ip_names = [str(value) for value in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    if wanted_ip is not None:
        return any(
            ipaddress.ip_address(value) == wanted_ip for value in ip_names
        )
    try:
        wanted_dns = wanted.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    if not dns_names and not san_present:
        # CN fallback is only for legacy certificates with no SAN extension.
        # If SAN exists but contains no DNS name, a matching CN must not make
        # an otherwise unrelated certificate valid for this hostname.
        from cryptography.x509.oid import NameOID
        dns_names = [
            attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
    for raw in dns_names:
        try:
            pattern = raw.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            continue
        if pattern == wanted_dns:
            return True
        if pattern.startswith("*.") and wanted_dns.endswith(pattern[1:]) \
                and wanted_dns.count(".") == pattern.count("."):
            return True
    return False


def expiry_days(cert: x509.Certificate) -> int:
    return (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
