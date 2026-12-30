"""Phase 2 ORM models: CA, intercept, match-and-replace, history, WS messages, storage usage."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CHAR,
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Sequence,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ProjectCA(Base):
    __tablename__ = "project_cas"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'rotated', 'revoked')", name="ck_project_cas_status"),
        CheckConstraint("algorithm = 'RSA-3072'", name="ck_project_cas_algorithm"),
        CheckConstraint("cert_fingerprint_sha256 ~ '^[0-9a-f]{64}$'", name="ck_project_cas_fingerprint"),
        CheckConstraint("not_after > not_before", name="ck_project_cas_validity"),
        Index("uq_project_cas_one_active", "project_id", unique=True, postgresql_where=text("status = 'active'")),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    key_id: Mapped[str] = mapped_column(Text, ForeignKey("encryption_keys.key_id"), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    common_name: Mapped[str] = mapped_column(Text, nullable=False)
    algorithm: Mapped[str] = mapped_column(Text, nullable=False, default="RSA-3072")
    cert_pem: Mapped[str] = mapped_column(Text, nullable=False)
    cert_fingerprint_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    encrypted_private_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)


class InterceptSettings(Base):
    __tablename__ = "intercept_settings"
    __table_args__ = (
        CheckConstraint("queue_soft_cap BETWEEN 1 AND 500", name="ck_intercept_settings_soft_cap"),
        CheckConstraint(
            "queue_hard_cap BETWEEN 1 AND 500 AND queue_hard_cap >= queue_soft_cap",
            name="ck_intercept_settings_hard_cap",
        ),
        CheckConstraint("hold_timeout_seconds BETWEEN 10 AND 300", name="ck_intercept_settings_hold_timeout"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    intercept_http_requests: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    intercept_http_responses: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    intercept_ws_messages: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    queue_soft_cap: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    queue_hard_cap: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    hold_timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class InterceptItem(Base):
    __tablename__ = "intercept_items"
    __table_args__ = (
        CheckConstraint(
            "item_kind IN ('http_request', 'http_response', 'ws_client_to_server', 'ws_server_to_client')",
            name="ck_intercept_items_kind",
        ),
        CheckConstraint(
            "status IN ('held', 'forwarded', 'dropped', 'expired_dropped', 'kill_switch_dropped')",
            name="ck_intercept_items_status",
        ),
        CheckConstraint("target_port BETWEEN 1 AND 65535", name="ck_intercept_items_port"),
        CheckConstraint("scheme IN ('http', 'https', 'ws', 'wss')", name="ck_intercept_items_scheme"),
        CheckConstraint("scope_hash_at_capture ~ '^[0-9a-f]{64}$'", name="ck_intercept_items_scope_hash"),
        CheckConstraint(
            "payload_sha256 IS NULL OR payload_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_intercept_items_payload_sha",
        ),
        CheckConstraint("payload_size_bytes >= 0", name="ck_intercept_items_payload_size"),
        CheckConstraint("expires_at > created_at", name="ck_intercept_items_expiry"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    item_kind: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="held")
    method: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_host: Mapped[str] = mapped_column(Text, nullable=False)
    target_port: Mapped[int] = mapped_column(Integer, nullable=False)
    scheme: Mapped[str] = mapped_column(Text, nullable=False)
    url_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    scope_hash_at_capture: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    authz_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("authorizations.id", ondelete="SET NULL"), nullable=True
    )
    lab_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    key_id: Mapped[str | None] = mapped_column(Text, ForeignKey("encryption_keys.key_id"), nullable=True)
    encrypted_payload: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    payload_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    redacted_preview: Mapped[str | None] = mapped_column(Text, nullable=True)
    preview_unavailable_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    was_modified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    body_purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    metadata_purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class MatchReplaceRule(Base):
    __tablename__ = "match_replace_rules"
    __table_args__ = (
        CheckConstraint("char_length(name) BETWEEN 1 AND 128", name="ck_match_replace_name_len"),
        CheckConstraint("priority BETWEEN 0 AND 10000", name="ck_match_replace_priority"),
        CheckConstraint("apply_phase IN ('before_intercept', 'after_intercept')", name="ck_match_replace_phase"),
        CheckConstraint(
            "target_part IN ('request_header', 'request_url', 'request_query', 'request_body', "
            "'response_header', 'response_body', 'ws_client_text', 'ws_server_text')",
            name="ck_match_replace_target_part",
        ),
        CheckConstraint("match_mode IN ('literal', 'regex')", name="ck_match_replace_mode"),
        CheckConstraint("char_length(pattern) BETWEEN 1 AND 512", name="ck_match_replace_pattern_len"),
        CheckConstraint("char_length(replacement) <= 4096", name="ck_match_replace_replacement_len"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    apply_phase: Mapped[str] = mapped_column(Text, nullable=False, default="before_intercept")
    target_part: Mapped[str] = mapped_column(Text, nullable=False)
    match_mode: Mapped[str] = mapped_column(Text, nullable=False)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    replacement: Mapped[str] = mapped_column(Text, nullable=False, default="")
    case_sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    updated_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ProxyHistory(Base):
    __tablename__ = "proxy_history"
    __table_args__ = (
        UniqueConstraint("project_id", "id", name="uq_proxy_history_project_id"),
        CheckConstraint("protocol IN ('http/1.1', 'h2', 'ws', 'wss')", name="ck_proxy_history_protocol"),
        CheckConstraint("char_length(method) BETWEEN 1 AND 32", name="ck_proxy_history_method_len"),
        CheckConstraint("scheme IN ('http', 'https', 'ws', 'wss')", name="ck_proxy_history_scheme"),
        CheckConstraint("port BETWEEN 1 AND 65535", name="ck_proxy_history_port"),
        CheckConstraint("status_code IS NULL OR status_code BETWEEN 100 AND 599", name="ck_proxy_history_status"),
        CheckConstraint("duration_ms >= 0", name="ck_proxy_history_duration"),
        CheckConstraint("request_bytes >= 0", name="ck_proxy_history_req_bytes"),
        CheckConstraint("response_bytes >= 0", name="ck_proxy_history_resp_bytes"),
        CheckConstraint("encrypted_bytes >= 0", name="ck_proxy_history_enc_bytes"),
        CheckConstraint(
            "body_parse_status IN ('parsed', 'redacted_partial', 'binary', 'compressed', "
            "'malformed', 'oversized', 'xml_blocked', 'truncated')",
            name="ck_proxy_history_body_parse_status",
        ),
        CheckConstraint("cardinality(tags) <= 20", name="ck_proxy_history_tags_cap"),
        CheckConstraint(
            "request_sha256 IS NULL OR request_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_proxy_history_req_sha256",
        ),
        CheckConstraint(
            "response_sha256 IS NULL OR response_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_proxy_history_resp_sha256",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    seq_no: Mapped[int] = mapped_column(BigInteger, Sequence("proxy_history_seq_no_seq"), nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    protocol: Mapped[str] = mapped_column(Text, nullable=False)
    method: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str] = mapped_column(Text, nullable=False)
    host: Mapped[str] = mapped_column(Text, nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    path_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    url_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mime_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    request_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    encrypted_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    tls_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    response_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_binary: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    has_ws: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    body_parse_status: Mapped[str] = mapped_column(Text, nullable=False, default="parsed")
    scope_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("scope_rules.id", ondelete="SET NULL"), nullable=True
    )
    authz_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("authorizations.id", ondelete="SET NULL"), nullable=True
    )
    lab_override: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pinned: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    organizer_linked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    notes_redacted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tags: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    key_id: Mapped[str] = mapped_column(Text, ForeignKey("encryption_keys.key_id"), nullable=False)
    request_blob_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_blob_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    response_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    request_preview_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_preview_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    search_text_redacted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    search_tsv: Mapped[str] = mapped_column(
        TSVECTOR,
        Computed(
            "to_tsvector('simple'::regconfig, "
            "coalesce(method, '') || ' ' || coalesce(host, '') || ' ' || coalesce(url_redacted, '') || ' ' || "
            "coalesce(mime_type, '') || ' ' || coalesce(notes_redacted, '') || ' ' || "
            "coalesce(search_text_redacted, ''))",
            persisted=True,
        ),
        nullable=False,
    )
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProxyWsMessage(Base):
    __tablename__ = "proxy_ws_messages"
    __table_args__ = (
        ForeignKeyConstraint(
            ["project_id", "history_id"],
            ["proxy_history.project_id", "proxy_history.id"],
            ondelete="CASCADE",
            name="fk_proxy_ws_messages_history_same_project",
        ),
        UniqueConstraint("history_id", "seq_no", name="uq_proxy_ws_messages_history_seq"),
        CheckConstraint("seq_no >= 1", name="ck_proxy_ws_seq_positive"),
        CheckConstraint("direction IN ('client_to_server', 'server_to_client')", name="ck_proxy_ws_direction"),
        CheckConstraint("opcode IN ('text', 'binary', 'close')", name="ck_proxy_ws_opcode"),
        CheckConstraint("payload_bytes BETWEEN 0 AND 1048576", name="ck_proxy_ws_payload_bytes"),
        CheckConstraint("encrypted_bytes >= 0", name="ck_proxy_ws_enc_bytes"),
        CheckConstraint(
            "body_parse_status IN ('parsed', 'redacted_partial', 'binary', 'compressed', "
            "'malformed', 'oversized', 'xml_blocked')",
            name="ck_proxy_ws_body_parse_status",
        ),
        CheckConstraint(
            "payload_sha256 IS NULL OR payload_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_proxy_ws_payload_sha256",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    history_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    seq_no: Mapped[int] = mapped_column(BigInteger, nullable=False)
    direction: Mapped[str] = mapped_column(Text, nullable=False)
    opcode: Mapped[str] = mapped_column(Text, nullable=False)
    payload_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    encrypted_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    body_parse_status: Mapped[str] = mapped_column(Text, nullable=False, default="parsed")
    key_id: Mapped[str] = mapped_column(Text, ForeignKey("encryption_keys.key_id"), nullable=False)
    blob_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    preview_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    search_text_redacted: Mapped[str] = mapped_column(Text, nullable=False, default="")
    search_tsv: Mapped[str] = mapped_column(
        TSVECTOR,
        Computed("to_tsvector('simple'::regconfig, coalesce(search_text_redacted, ''))", persisted=True),
        nullable=False,
    )
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ProjectStorageUsage(Base):
    __tablename__ = "project_storage_usage"
    __table_args__ = (
        CheckConstraint("history_item_count >= 0", name="ck_storage_usage_item_count"),
        CheckConstraint("history_encrypted_bytes >= 0", name="ck_storage_usage_enc_bytes"),
        CheckConstraint("ws_message_count >= 0", name="ck_storage_usage_ws_count"),
        CheckConstraint("ws_encrypted_bytes >= 0", name="ck_storage_usage_ws_bytes"),
        CheckConstraint("max_history_items >= 1", name="ck_storage_usage_max_items"),
        CheckConstraint("max_history_bytes >= 1", name="ck_storage_usage_max_bytes"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    history_item_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    history_encrypted_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    ws_message_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    ws_encrypted_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    max_history_items: Mapped[int] = mapped_column(BigInteger, nullable=False, default=500000)
    max_history_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=10737418240)
    warn_80_emitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    capacity_blocked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    capacity_blocked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
