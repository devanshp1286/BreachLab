"""RAM-only per-project CA cache & distinct ECDSA P-256 90-day leaf cert signer (zero disk keys)."""

from __future__ import annotations

import datetime
import ipaddress
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from OpenSSL import SSL
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from mitmproxy import certs

CA_LEAF_MAX_VALIDITY_DAYS = 90
DEFAULT_CA_IDLE_TTL_S = 900.0  # 15 min idle eviction
MAX_CACHED_PROJECTS = 128
MAX_CACHED_LEAVES_PER_PROJECT = 512


@dataclass
class _CachedProjectCA:
    project_id: str
    ca_id: str
    cert_pem: bytes
    cert_obj: x509.Certificate
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
    not_after: datetime.datetime
    last_used_mono: float
    leaves: OrderedDict[tuple[str, tuple[str, ...]], certs.CertStoreEntry] = field(default_factory=OrderedDict)


def _as_utc(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _format_san_key(sans: list[x509.GeneralName]) -> tuple[str, ...]:
    return tuple(str(getattr(s, "value", s)) for s in sans)


def load_dhparams_readonly(dh_file: Path | None = None) -> certs.DHParams:
    """Load DH params without ever writing to disk (falls back to in-memory DEFAULT_DHPARAM)."""
    if dh_file is not None and dh_file.is_file():
        return certs.CertStore.load_dhparam(dh_file)
    pem = certs.DEFAULT_DHPARAM
    bio = SSL._lib.BIO_new_mem_buf(pem, len(pem))  # type: ignore[attr-defined]
    if bio == SSL._ffi.NULL:  # type: ignore[attr-defined]
        raise RuntimeError("Error allocating BIO for in-memory DH params.")
    bio = SSL._ffi.gc(bio, SSL._lib.BIO_free)  # type: ignore[attr-defined]
    dh = SSL._lib.PEM_read_bio_DHparams(  # type: ignore[attr-defined]
        bio,
        SSL._ffi.NULL,  # type: ignore[attr-defined]
        SSL._ffi.NULL,  # type: ignore[attr-defined]
        SSL._ffi.NULL,  # type: ignore[attr-defined]
    )
    if dh == SSL._ffi.NULL:  # type: ignore[attr-defined]
        raise RuntimeError("Error parsing in-memory DH params.")
    return SSL._ffi.gc(dh, SSL._lib.DH_free)  # type: ignore[attr-defined]


def create_ephemeral_placeholder_certstore(dhparams: certs.DHParams) -> certs.CertStore:
    """Create a pure in-memory CertStore holding zero on-disk CA keys.

    Its default CA is never used for real MITM traffic because tls_start_client requires
    a verified project_id and signs leaves exclusively through ProjectCACache.
    """
    dummy_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BreachLab Unused Ephemeral Placeholder")])
    dummy_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(dummy_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(dummy_key, hashes.SHA256())
    )
    store = certs.CertStore(
        default_privatekey=dummy_key,
        default_ca=certs.Cert(dummy_cert),
        default_chain_file=None,
        default_crl=certs.dummy_crl(dummy_key, dummy_cert),
        dhparams=dhparams,
    )
    return store


class ProjectCACache:
    """Thread-safe RAM-only cache of project root CAs and distinct ECDSA P-256 leaf certs."""

    def __init__(
        self,
        *,
        idle_ttl_s: float = DEFAULT_CA_IDLE_TTL_S,
        now_fn: Callable[[], datetime.datetime] | None = None,
        mono_fn: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._idle_ttl_s = idle_ttl_s
        self._now_fn = now_fn or (lambda: datetime.datetime.now(datetime.timezone.utc))
        self._mono_fn = mono_fn or time.monotonic
        self._entries: OrderedDict[str, _CachedProjectCA] = OrderedDict()

    def _evict_expired_locked(self, now_utc: datetime.datetime, now_mono: float) -> None:
        stale = [
            pid
            for pid, entry in self._entries.items()
            if (now_mono - entry.last_used_mono) >= self._idle_ttl_s or entry.not_after <= now_utc
        ]
        for pid in stale:
            self._entries.pop(pid, None)

    def put_ca_material(self, *, project_id: str, ca_id: str, cert_pem: str, private_key_pem: str) -> None:
        cert_bytes = cert_pem.encode("ascii")
        cert_obj = x509.load_pem_x509_certificate(cert_bytes)
        priv_key = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
        not_after = _as_utc(cert_obj.not_valid_after_utc)
        now_utc = _as_utc(self._now_fn())
        if not_after <= now_utc:
            raise ValueError("Project CA certificate has expired.")
        if not isinstance(priv_key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            raise ValueError("Unsupported project CA key type.")

        entry = _CachedProjectCA(
            project_id=project_id,
            ca_id=ca_id,
            cert_pem=cert_bytes,
            cert_obj=cert_obj,
            private_key=priv_key,
            not_after=not_after,
            last_used_mono=self._mono_fn(),
        )
        with self._lock:
            self._evict_expired_locked(now_utc, entry.last_used_mono)
            self._entries[project_id] = entry
            self._entries.move_to_end(project_id)
            while len(self._entries) > MAX_CACHED_PROJECTS:
                self._entries.popitem(last=False)

    def evict_project(self, project_id: str) -> None:
        with self._lock:
            self._entries.pop(project_id, None)

    def evict_all(self) -> None:
        with self._lock:
            self._entries.clear()

    def has_active_ca(self, project_id: str) -> bool:
        now_utc = _as_utc(self._now_fn())
        now_mono = self._mono_fn()
        with self._lock:
            self._evict_expired_locked(now_utc, now_mono)
            return project_id in self._entries

    def get_or_issue_leaf(
        self,
        *,
        project_id: str,
        common_name: str,
        sans: list[x509.GeneralName],
    ) -> certs.CertStoreEntry | None:
        now_utc = _as_utc(self._now_fn())
        now_mono = self._mono_fn()
        clean_cn = (common_name or "").strip().lower().rstrip(".")[:64]
        san_list: list[x509.GeneralName] = []
        seen_vals: set[str] = set()
        for sn in sans:
            key_s = str(getattr(sn, "value", sn)).lower().rstrip(".")
            if key_s and key_s not in seen_vals:
                seen_vals.add(key_s)
                san_list.append(sn)
        if not san_list and clean_cn:
            try:
                san_list.append(x509.IPAddress(ipaddress.ip_address(clean_cn)))
            except ValueError:
                san_list.append(x509.DNSName(clean_cn))
        cache_key = (clean_cn, _format_san_key(san_list))

        with self._lock:
            self._evict_expired_locked(now_utc, now_mono)
            entry = self._entries.get(project_id)
            if entry is None:
                return None
            entry.last_used_mono = now_mono
            self._entries.move_to_end(project_id)
            cached_leaf = entry.leaves.get(cache_key)
            if cached_leaf is not None:
                leaf_exp = _as_utc(cached_leaf.cert.to_cryptography().not_valid_after_utc)
                if leaf_exp > now_utc + datetime.timedelta(minutes=5):
                    entry.leaves.move_to_end(cache_key)
                    return cached_leaf
                entry.leaves.pop(cache_key, None)

            ca_cert = entry.cert_obj
            ca_key = entry.private_key
            ca_not_after = entry.not_after
            ca_id = entry.ca_id

        # Sign distinct ECDSA P-256 leaf keypair outside the lock (never reuses root CA key).
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        not_after = min(now_utc + datetime.timedelta(days=CA_LEAF_MAX_VALIDITY_DAYS), ca_not_after)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BreachLab Proxy Leaf"),
                x509.NameAttribute(NameOID.COMMON_NAME, clean_cn or "breachlab-leaf"),
            ]
        )
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now_utc - datetime.timedelta(minutes=5))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
        )
        if san_list:
            builder = builder.add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        leaf_cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
        leaf_entry = certs.CertStoreEntry(
            cert=certs.Cert(leaf_cert),
            privatekey=leaf_key,
            chain_file=None,
            chain_certs=[],
        )

        with self._lock:
            cur = self._entries.get(project_id)
            if cur is not None and cur.ca_id == ca_id:
                cur.leaves[cache_key] = leaf_entry
                cur.leaves.move_to_end(cache_key)
                while len(cur.leaves) > MAX_CACHED_LEAVES_PER_PROJECT:
                    cur.leaves.popitem(last=False)
        return leaf_entry
