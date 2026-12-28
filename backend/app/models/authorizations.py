"""Authorization records and immutable encrypted evidence models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    BigInteger,
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Authorization(Base):
    __tablename__ = "authorizations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'active', 'rejected', 'expired', 'revoked', 'invalidated_scope_change')",
            name="ck_authorizations_status",
        ),
        CheckConstraint("expires_at > start_at", name="ck_authorizations_window"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_canonical: Mapped[dict] = mapped_column(JSONB, nullable=False)
    approved_scope_version: Mapped[int] = mapped_column(Integer, nullable=False)
    approved_scope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    effective_scope_version: Mapped[int] = mapped_column(Integer, nullable=False)
    effective_scope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    requester_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    requester_role: Mapped[str] = mapped_column(Text, nullable=False)
    approver_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    approver_email: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver_role: Mapped[str | None] = mapped_column(Text, nullable=True)
    external_authorizer: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    allowed_modes: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="pending")
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    invalidation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("authorizations.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AuthorizationEvidence(Base):
    __tablename__ = "authorization_evidence"
    __table_args__ = (
        CheckConstraint(
            "mime_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')",
            name="ck_authz_evidence_mime",
        ),
        CheckConstraint("size_bytes > 0 AND size_bytes <= 10485760", name="ck_authz_evidence_size"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    authorization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("authorizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    storage_key: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, unique=True)
    original_filename: Mapped[str] = mapped_column(Text, nullable=False)
    mime_type: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hex: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    key_id: Mapped[str] = mapped_column(Text, ForeignKey("encryption_keys.key_id"), nullable=False)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
