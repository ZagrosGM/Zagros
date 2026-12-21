"""VLESS-native encryption (vlessenc / ML-KEM-768) key material.

Xray's VLESS protocol can wrap its payload in a second, post-quantum
encryption layer (``"decryption"`` on the inbound, ``"encryption"`` on
every client).  Both sides are dotted strings:

    decryption: mlkem768x25519plus.<native|xorpub|random>.<Ns|A-Bs>.<key>
    encryption: mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>.<key>

* the inbound key is a PRIVATE key: an X25519 scalar (32 bytes) or an
  ML-KEM-768 seed (64 bytes);
* the client key is the MATCHING PUBLIC key: 32 bytes for X25519, the
  1184-byte ML-KEM-768 encapsulation key otherwise — which is exactly
  what ``xray vlessenc`` prints as its "decryption"/"encryption" line
  pair (verified against xray 26.11.9 and 26.3.27: the printed pair is a
  derived keypair, not two independent secrets).

This module mints such pairs in pure Python (``cryptography``'s ML-KEM
and the project's X25519 helper) so the panel never needs the xray
binary to power the wizard's "generate" button.
"""
from __future__ import annotations

import base64
import secrets as _secrets

ALGORITHM = "mlkem768x25519plus"
MODES = ("native", "xorpub", "random")
#: server-side inner-key rotation window (seconds or "a-b" seconds)
ROTATION_SECONDS = 600
#: client-side rtt variant for the encryption string
CLIENT_RTT = "0rtt"
#: lengths (bytes) of the two key families
X25519_KEY_BYTES = 32
MLKEM768_SEED_BYTES = 64
MLKEM768_PUBLIC_BYTES = 1184
#: xray's own rule: a dot component shorter than 20 chars is padding
#: (and must be skipped when parsing a decryption string)
MIN_KEY_CHARS = 20


class VlessEncryptionError(ValueError):
    """Invalid/unsupported VLESS encryption material."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise VlessEncryptionError("empty key")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # noqa: BLE001 - normalize as domain error
        raise VlessEncryptionError(f"key is not base64url: {text[:12]!r}…") from exc


def _norm_mode(mode: str | None) -> str:
    value = (mode or "native").strip().lower()
    if value not in MODES:
        raise VlessEncryptionError(
            f"mode '{mode}' is not a vlessenc XOR mode ({', '.join(MODES)})"
        )
    return value


def _norm_seconds(seconds: str | int | None) -> str:
    if seconds is None or seconds == "":
        return f"{ROTATION_SECONDS}s"
    value = str(seconds).strip().lower()
    if value.endswith("s"):
        value = value[:-1]
    bounds = value.split("-", 1)
    try:
        numbers = [int(b) for b in bounds]
    except ValueError as exc:
        raise VlessEncryptionError(
            f"rotation seconds must be an int or 'a-b' range, got {seconds!r}"
        ) from exc
    if any(n <= 0 for n in numbers) or (
            len(numbers) == 2 and numbers[1] < numbers[0]):
        raise VlessEncryptionError(
            f"rotation seconds must be positive (and a<=b), got {seconds!r}"
        )
    return f"{'-'.join(str(n) for n in numbers)}s"


def generate_pair(kind: str = "x25519", *, mode: str | None = "native",
                  seconds: str | int | None = None,
                  rtt: str = CLIENT_RTT) -> dict[str, str]:
    """Mint (decryption, encryption) strings for one auth family.

    ``kind`` is ``x25519`` (32-byte scalar → 32-byte public key) or
    ``mlkem768`` (64-byte ML-KEM-768 seed → 1184-byte encapsulation key).
    The same wire spelling as ``xray vlessenc`` is produced; the private
    key (decryption) is returned to the caller to store on the inbound,
    the public key (encryption) is what clients receive.
    """
    family = (kind or "x25519").strip().lower()
    xor_mode = _norm_mode(mode)
    rotation = _norm_seconds(seconds)
    if family == "x25519":
        from app.crypto import x25519 as _x25519

        private_key, public_key = _x25519.generate_keypair()
        private_text, public_text = _b64url(private_key), _b64url(public_key)
    elif family in ("mlkem768", "mlkem", "ml-kem-768"):
        from cryptography.hazmat.primitives.asymmetric import mlkem

        seed = mlkem.MLKEM768PrivateKey.generate()
        private_text = _b64url(
            seed.private_bytes_raw()
            if hasattr(seed, "private_bytes_raw") else _mlkem_seed_bytes(seed)
        )
        public_text = _b64url(seed.public_key().public_bytes_raw())
    else:
        raise VlessEncryptionError(
            f"unknown vlessenc auth kind '{kind}' (expected x25519 or mlkem768)"
        )
    client_rtt = (rtt or CLIENT_RTT).strip().lower()
    if client_rtt not in ("0rtt", "1rtt"):
        raise VlessEncryptionError(
            f"client rtt must be 0rtt or 1rtt, got {rtt!r}")
    return {
        "kind": family,
        "mode": xor_mode,
        "decryption": f"{ALGORITHM}.{xor_mode}.{rotation}.{private_text}",
        "encryption": f"{ALGORITHM}.{xor_mode}.{client_rtt}.{public_text}",
    }


def _mlkem_seed_bytes(key) -> bytes:
    """64-byte seed for an ML-KEM-768 key whose backend lacks the raw getter."""
    from cryptography.hazmat.primitives import serialization as _ser

    raw = key.private_bytes(
        _ser.Encoding.Raw, _ser.PrivateFormat.Raw, _ser.NoEncryption())
    return raw[:MLKEM768_SEED_BYTES]


def client_decryption_to_encryption(decryption: str) -> str:
    """Derive the client-side ``encryption`` string from a server
    ``decryption`` value (what the inbound holds).  Raises on anything
    that is not a full vlessenc decryption string (``none`` included)."""
    spec = parse(decryption)
    if spec["padding"] or len(spec["keys"]) != 1:
        raise VlessEncryptionError(
            "cannot derive a client key from a padded / multi-key decryption string")
    raw = _b64url_decode(spec["keys"][0])
    if len(raw) == X25519_KEY_BYTES:
        from app.crypto import x25519 as _x25519

        public = _x25519.public_from_private(raw)
        public_text = _b64url(public)
    elif len(raw) == MLKEM768_SEED_BYTES:
        from cryptography.hazmat.primitives.asymmetric import mlkem

        key = mlkem.MLKEM768PrivateKey.from_seed_bytes(raw)
        public_text = _b64url(key.public_key().public_bytes_raw())
    else:
        raise VlessEncryptionError(
            f"a decryption key must be {X25519_KEY_BYTES} (x25519) or "
            f"{MLKEM768_SEED_BYTES} (mlkem768 seed) bytes, got {len(raw)}")
    return (f"{ALGORITHM}.{spec['mode']}.{CLIENT_RTT}."
            f"{public_text}")


def _parse_header(value: str, *, client: bool) -> dict:
    parts = value.split(".")
    if len(parts) < 4 or parts[0] != ALGORITHM:
        raise VlessEncryptionError(
            f"not a {ALGORITHM} value: {value[:32]!r}…")
    mode = parts[1]
    if mode not in MODES:
        raise VlessEncryptionError(
            f"unknown vlessenc xor mode '{mode}' (expected one of {', '.join(MODES)})")
    if client:
        if parts[2] not in ("0rtt", "1rtt"):
            raise VlessEncryptionError(
                f"client encryption needs '0rtt' or '1rtt', got '{parts[2]}'")
        seconds = None
    else:
        raw_seconds = parts[2][:-1] if parts[2].endswith("s") else parts[2]
        bounds = raw_seconds.split("-", 1)
        try:
            nums = [int(b) for b in bounds]
        except ValueError as exc:
            raise VlessEncryptionError(
                f"server decryption needs '<N>s' or '<A-B>s', got '{parts[2]}'") from exc
        if any(n <= 0 for n in nums) or (len(nums) == 2 and nums[1] < nums[0]):
            raise VlessEncryptionError(
                f"server rotation seconds must be positive (a<=b), got '{parts[2]}'")
        seconds = nums
    padding: list[str] = []
    keys: list[str] = []
    for token in parts[3:]:
        if len(token) < MIN_KEY_CHARS:
            padding.append(token)
            continue
        raw = _b64url_decode(token)
        allowed = (
            (X25519_KEY_BYTES, MLKEM768_PUBLIC_BYTES) if client
            else (X25519_KEY_BYTES, MLKEM768_SEED_BYTES)
        )
        if len(raw) not in allowed:
            raise VlessEncryptionError(
                f"key length {len(raw)} is invalid for "
                f"{'encryption' if client else 'decryption'} "
                f"(expected {' or '.join(str(x) for x in allowed)} bytes)")
        keys.append(token)
    if not keys:
        raise VlessEncryptionError("the value carries no key component")
    return {"mode": mode, "seconds": seconds, "padding": padding, "keys": keys}


def parse(value: str) -> dict:
    """Parse a server-side ``decryption`` string (``xray vlessenc`` form)."""
    return _parse_header(str(value or ""), client=False)


def parse_client(value: str) -> dict:
    """Parse a client-side ``encryption`` string."""
    return _parse_header(str(value or ""), client=True)


def is_enabled(settings: dict, *, client: bool = False) -> bool:
    """True when VLESS encryption is active (mirrors 3x-ui's rule:
    the side that matters carries something other than ''/'none')."""
    if client:
        value = str(settings.get("encryption") or "").strip()
    else:
        value = str(settings.get("decryption") or "").strip()
    return value not in ("", "none")


def validate_inbound(value: str | None, *, context: str = "vless inbound",
                     allow_none: bool = True) -> str:
    """Full validation of a wizard-supplied ``decryption`` value.

    Returns the normalized value (``"none"`` when empty) or raises
    :class:`VlessEncryptionError` with an operator-readable message.
    """
    text = str(value or "").strip() or ("none" if allow_none else "")
    if text == "none":
        if allow_none:
            return "none"
        raise VlessEncryptionError(f"{context}: decryption cannot be 'none'")
    if text == "none-":  # never valid
        raise VlessEncryptionError(f"{context}: invalid decryption value")
    try:
        parse(text)
    except VlessEncryptionError as exc:
        raise VlessEncryptionError(f"{context}: {exc}") from exc
    return text


def validate_client(value: str | None, *, context: str = "vless client") -> str:
    """Validate a client-side ``encryption`` string; ``""``/``none`` pass."""
    text = str(value or "").strip()
    if text in ("", "none"):
        return "none" if text == "none" else ""
    try:
        parse_client(text)
    except VlessEncryptionError as exc:
        raise VlessEncryptionError(f"{context}: {exc}") from exc
    return text
