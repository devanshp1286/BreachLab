"""Scope, pass-through, and admin-approved lab target models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import CIDR
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ScopeRule(Base):
    __tablename__ = "scope_rules"
    __table_args__ = (
        CheckConstraint("rule_type IN ('include', 'exclude')", name="ck_scope_rules_type"),
        CheckConstraint("scheme IN ('http', 'https', 'ws', 'wss', 'any')", name="ck_scope_rules_scheme"),
        CheckConstraint("host_pattern <> '*'", name="ck_scope_rules_no_bare_wildcard"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_type: Mapped[str] = mapped_column(Text, nullable=False)
    scheme: Mapped[str] = mapped_column(Text, nullable=False, default="any")
    host_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    is_wildcard: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cidr: Mapped[str | None] = mapped_column(CIDR, nullable=True)
    ports: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False)
    path_prefix: Mapped[str] = mapped_column(Text, nullable=False, default="/")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class PassthroughRule(Base):
    __tablename__ = "passthrough_rules"
    __table_args__ = (
        CheckConstraint("host_pattern <> '*'", name="ck_passthrough_no_bare_wildcard"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    host_pattern: Mapped[str] = mapped_column(Text, nullable=False)
    is_wildcard: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ports: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class LabTarget(Base):
    __tablename__ = "lab_targets"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'revoked', 'expired')", name="ck_lab_targets_status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(Text, nullable=False)
    cidr: Mapped[str] = mapped_column(CIDR, nullable=False)
    ports: Mapped[list[int]] = mapped_column(ARRAY(Integer), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
