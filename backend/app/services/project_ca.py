"""Per-project CA generation, encrypted key storage, leaf signing, rotation & TLS settings (Phase 2 Task 4)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import redis
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError

from app.crypto.envelope import CryptoError, decrypt_field, encrypt_field
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now
from app.storage.evidence import get_or_create_project_dek, load_project_dek

CA_EVENTS_CHANNEL = "ca:events"
CA_ROOT_KEY_BITS = 3072
CA_ROOT_VALIDITY_DAYS = 365
CA_LEAF_VALIDITY_DAYS = 90
CA_EXPIRY_WARNING_DAYS = 30
ALLOWED_CA_FORMATS = frozenset({"pem", "crt", "der"})

_CA_READ_ROLES = frozenset({"project_owner", "tester"})
_CA_WRITE_ROLES = frozenset({"project_owner"})


def _ca_key_aad(
    *,
    project_id: uuid.UUID,
    ca_id: uuid.UUID,
    cert_fingerprint_sha256: str,
) -> bytes:
    return (
        f"bl-project-ca|v1|project|{project_id}|ca|{ca_id}|fp|{cert_fingerprint_sha256}".encode("utf-8")
    )


def _audit_or_503(conn: Connection, event: AuditEventInput) -> None:
    try:
        append_audit_event(conn, event)
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def _publish_ca_event(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, separators=(",", ":"))
    try:
        rclient.publish(CA_EVENTS_CHANNEL, raw)
        rclient.publish(WS_REVOCATION_CHANNEL, raw)
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Certificate broadcast channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _generate_root_ca_material(
    *,
    project_id: uuid.UUID,
    project_slug: str,
    now: datetime,
) -> tuple[str, str, bytes, str, datetime, datetime]:
    """Generate a fresh RSA-3072 root CA valid for 365 days.

    Returns (common_name, cert_pem, private_key_pem_bytes, fingerprint_sha256, not_before, not_after).
    """
    current = _as_utc(now)
    not_before = current
    not_after = current + timedelta(days=CA_ROOT_VALIDITY_DAYS)
    common_name = f"BreachLab Project CA ({project_slug[:32]})"

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=CA_ROOT_KEY_BITS)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BreachLab"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"project:{project_id}"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()), critical=False)
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    fingerprint = hashlib.sha256(cert_der).hexdigest()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return common_name, cert_pem, priv_pem, fingerprint, not_before, not_after


def issue_leaf_certificate(
    *,
    ca_cert_pem: str,
    ca_private_key_pem: bytes,
    hostname: str,
    now: datetime | None = None,
) -> tuple[bytes, bytes]:
    """Sign a distinct ECDSA P-256 leaf certificate (90 d max, capped by root CA expiry).

    Returns (leaf_cert_pem_bytes, leaf_private_key_pem_bytes). Never reuses the root CA key.
    """
    current = _as_utc(now or utc_now())
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode("ascii"))
    ca_key = serialization.load_pem_private_key(ca_private_key_pem, password=None)
    ca_not_after = _as_utc(ca_cert.not_valid_after_utc)
    if ca_not_after <= current:
        raise ValueError("Cannot issue leaf certificate from an expired project CA.")

    clean_host = hostname.strip().lower().rstrip(".")
    if not clean_host or any(ch in clean_host for ch in "\r\n\x00 /\\"):
        raise ValueError("Invalid leaf certificate hostname.")

    san_entry: x509.GeneralName
    try:
        san_entry = x509.IPAddress(ipaddress.ip_address(clean_host))
    except ValueError:
        san_entry = x509.DNSName(clean_host)

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    not_after = min(current + timedelta(days=CA_LEAF_VALIDITY_DAYS), ca_not_after)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "BreachLab Proxy Leaf"),
            x509.NameAttribute(NameOID.COMMON_NAME, clean_host[:64]),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(current)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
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
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return (
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )


def _format_ca_metadata(row: Any, *, now: datetime) -> dict[str, Any]:
    not_after = _as_utc(row.not_after)
    not_before = _as_utc(row.not_before)
    remaining_s = (not_after - _as_utc(now)).total_seconds()
    days_remaining = max(0, int(remaining_s // 86400))
    return {
        "ca_id": str(row.id),
        "project_id": str(row.project_id),
        "status": str(row.status),
        "common_name": str(row.common_name),
        "algorithm": str(row.algorithm),
        "cert_fingerprint_sha256": str(row.cert_fingerprint_sha256).strip(),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": remaining_s <= 0,
        "expires_soon": 0 < remaining_s <= (CA_EXPIRY_WARNING_DAYS * 86400),
        "days_remaining": days_remaining,
        "created_by": str(row.created_by),
        "created_at": _as_utc(row.created_at).isoformat(),
        "rotated_at": _as_utc(row.rotated_at).isoformat() if row.rotated_at is not None else None,
        "rotated_by": str(row.rotated_by) if row.rotated_by is not None else None,
    }


def _insert_new_active_ca(
    conn: Connection,
    *,
    kek: bytes,
    project_id: uuid.UUID,
    project_slug: str,
    actor_user_id: uuid.UUID,
    now: datetime,
) -> Any:
    ca_id = uuid.uuid4()
    common_name, cert_pem, priv_pem, fingerprint, not_before, not_after = _generate_root_ca_material(
        project_id=project_id,
        project_slug=project_slug,
        now=now,
    )
    key_id, dek = get_or_create_project_dek(conn, kek, project_id)
    encrypted_key = encrypt_field(
        dek,
        priv_pem,
        aad=_ca_key_aad(project_id=project_id, ca_id=ca_id, cert_fingerprint_sha256=fingerprint),
    )
    return conn.execute(
        text(
            """
            INSERT INTO public.project_cas (
                id, project_id, key_id, status, common_name, algorithm,
                cert_pem, cert_fingerprint_sha256, encrypted_private_key,
                not_before, not_after, created_by, created_at
            )
            VALUES (
                CAST(:id AS pg_catalog.uuid),
                CAST(:pid AS pg_catalog.uuid),
                CAST(:kid AS pg_catalog.text),
                'active',
                CAST(:cn AS pg_catalog.text),
                'RSA-3072',
                CAST(:pem AS pg_catalog.text),
                CAST(:fp AS pg_catalog.bpchar),
                CAST(:enc_key AS pg_catalog.bytea),
                CAST(:nb AS pg_catalog.timestamptz),
                CAST(:na AS pg_catalog.timestamptz),
                CAST(:cb AS pg_catalog.uuid),
                CAST(:now AS pg_catalog.timestamptz)
            )
            RETURNING id, project_id, key_id, status, common_name, algorithm,
                      cert_pem, cert_fingerprint_sha256, not_before, not_after,
                      created_by, created_at, rotated_at, rotated_by
            """
        ),
        {
            "id": str(ca_id),
            "pid": str(project_id),
            "kid": key_id,
            "cn": common_name,
            "pem": cert_pem,
            "fp": fingerprint,
            "enc_key": encrypted_key,
            "nb": not_before,
            "na": not_after,
            "cb": str(actor_user_id),
            "now": now,
        },
    ).one()


def _require_ca_reader(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role != "admin" and project_role not in _CA_READ_ROLES:
        raise AppError(403, "FORBIDDEN", "Insufficient permissions to access the project CA.")


def _require_ca_writer(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role != "admin" and project_role not in _CA_WRITE_ROLES:
        raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can manage the project CA.")


def get_project_ca(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_ca_reader(actor, project_role)
        row = conn.execute(
            text(
                """
                SELECT id, project_id, status, common_name, algorithm, cert_fingerprint_sha256,
                       not_before, not_after, created_by, created_at, rotated_at, rotated_by
                  FROM public.project_cas
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                 LIMIT 1
                """
            ),
            {"pid": str(project_id)},
        ).one_or_none()
    if row is None:
        return {"project_id": str(project_id), "ca": None}
    return {"project_id": str(project_id), "ca": _format_ca_metadata(row, now=current)}


def generate_project_ca(
    engine: Engine,
    *,
    kek: bytes,
    actor: ActiveSession,
    project_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    try:
        with engine.begin() as conn:
            proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
            _require_ca_writer(actor, project_role)
            if str(proj.status) == "archived":
                raise AppError(409, "CONFLICT", "Cannot generate a CA for an archived project.")
            acquire_project_access_lock(conn, project_id)
            # Re-check project status and existing active CA under lock.
            proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
            _require_ca_writer(actor, project_role)
            if str(proj.status) == "archived":
                raise AppError(409, "CONFLICT", "Cannot generate a CA for an archived project.")
            existing = conn.execute(
                text(
                    "SELECT id FROM public.project_cas "
                    "WHERE project_id = CAST(:pid AS pg_catalog.uuid) AND status = 'active' LIMIT 1"
                ),
                {"pid": str(project_id)},
            ).one_or_none()
            if existing is not None:
                raise AppError(409, "CA_ALREADY_EXISTS", "An active CA already exists for this project; use rotate instead.")
            row = _insert_new_active_ca(
                conn,
                kek=kek,
                project_id=project_id,
                project_slug=str(proj.slug),
                actor_user_id=actor.user_id,
                now=current,
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="ca.generated",
                    target_resource_type="project_ca",
                    target_resource_id=str(row.id),
                    outcome="success",
                    metadata={
                        "ca_id": str(row.id),
                        "common_name": str(row.common_name),
                        "algorithm": str(row.algorithm),
                        "cert_fingerprint_sha256": str(row.cert_fingerprint_sha256).strip(),
                        "not_after": _as_utc(row.not_after).isoformat(),
                    },
                ),
            )
    except IntegrityError as exc:
        raise AppError(409, "CA_ALREADY_EXISTS", "An active CA already exists for this project.") from exc
    return {"project_id": str(project_id), "ca": _format_ca_metadata(row, now=current)}


def rotate_project_ca(
    engine: Engine,
    rclient: redis.Redis,
    *,
    kek: bytes,
    actor: ActiveSession,
    project_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_ca_writer(actor, project_role)
        require_fresh_step_up(actor, now=current)
        if str(proj.status) == "archived":
            raise AppError(409, "CONFLICT", "Cannot rotate the CA of an archived project.")
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_ca_writer(actor, project_role)
        if str(proj.status) == "archived":
            raise AppError(409, "CONFLICT", "Cannot rotate the CA of an archived project.")

        old_row = conn.execute(
            text(
                """
                SELECT id, cert_fingerprint_sha256
                  FROM public.project_cas
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                   FOR UPDATE
                """
            ),
            {"pid": str(project_id)},
        ).one_or_none()
        old_ca_id: str | None = None
        if old_row is not None:
            old_ca_id = str(old_row.id)
            conn.execute(
                text(
                    """
                    UPDATE public.project_cas
                       SET status = 'rotated',
                           rotated_at = CAST(:now AS pg_catalog.timestamptz),
                           rotated_by = CAST(:uid AS pg_catalog.uuid)
                     WHERE id = CAST(:cid AS pg_catalog.uuid)
                    """
                ),
                {"now": current, "uid": str(actor.user_id), "cid": old_ca_id},
            )

        new_row = _insert_new_active_ca(
            conn,
            kek=kek,
            project_id=project_id,
            project_slug=str(proj.slug),
            actor_user_id=actor.user_id,
            now=current,
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="ca.rotated",
                target_resource_type="project_ca",
                target_resource_id=str(new_row.id),
                outcome="success",
                metadata={
                    "old_ca_id": old_ca_id,
                    "new_ca_id": str(new_row.id),
                    "algorithm": str(new_row.algorithm),
                    "cert_fingerprint_sha256": str(new_row.cert_fingerprint_sha256).strip(),
                    "not_after": _as_utc(new_row.not_after).isoformat(),
                },
            ),
        )
        _publish_ca_event(
            rclient,
            {
                "type": "ca_rotated",
                "project_id": str(project_id),
                "old_ca_id": old_ca_id,
                "new_ca_id": str(new_row.id),
                "cert_fingerprint_sha256": str(new_row.cert_fingerprint_sha256).strip(),
            },
        )
    return {
        "project_id": str(project_id),
        "rotated_previous_ca_id": old_ca_id,
        "ca": _format_ca_metadata(new_row, now=current),
    }


def download_project_ca_public_cert(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    fmt: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bytes, str, str]:
    """Download public CA certificate only (.pem, .crt, or .der). Audited fail-closed."""
    clean_fmt = fmt.strip().lower()
    if clean_fmt not in ALLOWED_CA_FORMATS:
        raise AppError(422, "VALIDATION_ERROR", "format must be one of: pem, crt, der.")

    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_ca_reader(actor, project_role)
        row = conn.execute(
            text(
                """
                SELECT id, cert_pem, cert_fingerprint_sha256
                  FROM public.project_cas
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                 LIMIT 1
                """
            ),
            {"pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "No active CA certificate exists for this project.")

        cert_pem_bytes = str(row.cert_pem).encode("ascii")
        # Defense in depth: verify serialized payload is strictly a public certificate.
        parsed_cert = x509.load_pem_x509_certificate(cert_pem_bytes)
        if b"PRIVATE KEY" in cert_pem_bytes:
            raise AppError(500, "INTERNAL_ERROR", "An unexpected internal error occurred.")

        if clean_fmt == "der":
            payload = parsed_cert.public_bytes(serialization.Encoding.DER)
            media_type = "application/pkix-cert"
        else:
            payload = parsed_cert.public_bytes(serialization.Encoding.PEM)
            media_type = "application/x-pem-file" if clean_fmt == "pem" else "application/x-x509-ca-cert"

        filename = f"breachlab-{proj.slug}-ca.{clean_fmt}"
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="ca.downloaded",
                target_resource_type="project_ca",
                target_resource_id=str(row.id),
                outcome="success",
                metadata={
                    "ca_id": str(row.id),
                    "format": clean_fmt,
                    "cert_fingerprint_sha256": str(row.cert_fingerprint_sha256).strip(),
                },
            ),
        )
    return payload, media_type, filename


def decrypt_project_ca_material(
    conn: Connection,
    *,
    kek: bytes,
    project_id: uuid.UUID,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Internal helper ONLY (for Phase 2 Task 5 credential-gated control plane; never exposed publicly).

    Verifies active non-expired CA and decrypts private key with project+CA+fingerprint-bound AAD.
    """
    current = _as_utc(now or utc_now())
    row = conn.execute(
        text(
            """
            SELECT id, project_id, key_id, cert_pem, cert_fingerprint_sha256,
                   encrypted_private_key, not_before, not_after
              FROM public.project_cas
             WHERE project_id = CAST(:pid AS pg_catalog.uuid)
               AND status = 'active'
             LIMIT 1
            """
        ),
        {"pid": str(project_id)},
    ).one_or_none()
    if row is None:
        raise AppError(404, "NOT_FOUND", "No active CA exists for this project.")
    if _as_utc(row.not_after) <= current:
        raise AppError(403, "CA_EXPIRED", "The project CA certificate has expired.")

    ca_id = row.id if isinstance(row.id, uuid.UUID) else uuid.UUID(str(row.id))
    fp = str(row.cert_fingerprint_sha256).strip()
    dek = load_project_dek(conn, kek, project_id, str(row.key_id))
    try:
        priv_pem = decrypt_field(
            dek,
            bytes(row.encrypted_private_key),
            aad=_ca_key_aad(project_id=project_id, ca_id=ca_id, cert_fingerprint_sha256=fp),
        )
    except CryptoError as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Project CA key material failed integrity verification.") from exc
    return {
        "ca_id": str(ca_id),
        "project_id": str(project_id),
        "cert_pem": str(row.cert_pem),
        "private_key_pem": priv_pem,
        "cert_fingerprint_sha256": fp,
        "not_after": _as_utc(row.not_after).isoformat(),
    }


def get_project_tls_settings(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
) -> dict[str, Any]:
    with engine.begin() as conn:
        proj, _project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role == "auditor":
            raise AppError(403, "FORBIDDEN", "Auditors cannot access proxy TLS settings.")
    return {
        "project_id": str(project_id),
        "allow_invalid_upstream_tls": bool(proj.allow_invalid_upstream_tls),
    }


def update_project_tls_settings(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    allow_invalid_upstream_tls: bool,
    reason: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    clean_reason = reason.strip()
    if not (1 <= len(clean_reason) <= 500):
        raise AppError(422, "VALIDATION_ERROR", "reason must be between 1 and 500 characters.")

    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_ca_writer(actor, project_role)
        require_fresh_step_up(actor, now=current)
        if str(proj.status) == "archived":
            raise AppError(409, "CONFLICT", "Cannot modify proxy TLS settings of an archived project.")

        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_ca_writer(actor, project_role)
        if str(proj.status) == "archived":
            raise AppError(409, "CONFLICT", "Cannot modify proxy TLS settings of an archived project.")

        before = bool(proj.allow_invalid_upstream_tls)
        after = bool(allow_invalid_upstream_tls)
        conn.execute(
            text(
                """
                UPDATE public.projects
                   SET allow_invalid_upstream_tls = :val
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"val": after, "pid": str(project_id)},
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="project.invalid_upstream_tls_updated",
                target_resource_type="project",
                target_resource_id=str(project_id),
                outcome="success",
                lab_override=after,
                metadata={
                    "before": before,
                    "after": after,
                    "reason": clean_reason,
                },
            ),
        )
        _publish_ca_event(
            rclient,
            {
                "type": "tls_settings_updated",
                "project_id": str(project_id),
                "allow_invalid_upstream_tls": after,
            },
        )
    return {
        "project_id": str(project_id),
        "allow_invalid_upstream_tls": after,
    }
