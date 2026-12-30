"""Project and project membership models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    Boolean,
    CHAR,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Text,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'", name="ck_projects_slug_format"),
        CheckConstraint("status IN ('active', 'archived', 'soft_deleted')", name="ck_projects_status"),
        CheckConstraint("target_scope_version >= 0", name="ck_projects_scope_version"),
        CheckConstraint("max_authz_days BETWEEN 1 AND 365", name="ck_projects_max_authz_days"),
        CheckConstraint("cardinality(custom_redacted_headers) <= 50", name="ck_projects_custom_redacted_headers_cap"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False, default="active")
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    legal_hold_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_scope_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    scope_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    unredacted_export_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_invalid_upstream_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    custom_redacted_headers: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    max_authz_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    created_by: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    purge_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProjectMember(Base):
    __tablename__ = "project_members"
    __table_args__ = (
        CheckConstraint("role IN ('project_owner', 'tester', 'viewer')", name="ck_project_members_role"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(Text, nullable=False)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
