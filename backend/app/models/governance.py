"""Kill-switch state and request budget configuration models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class KillSwitchState(Base):
    __tablename__ = "kill_switch_state"

    scope_key: Mapped[str] = mapped_column(Text, primary_key=True)
    stopped: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    engaged_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    engaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resumed_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    resumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class BudgetConfig(Base):
    __tablename__ = "budget_configs"

    scope_key: Mapped[str] = mapped_column(Text, primary_key=True)
    rps: Mapped[int] = mapped_column(Integer, nullable=False)
    rpm: Mapped[int] = mapped_column(Integer, nullable=False)
    rpd: Mapped[int] = mapped_column(BigInteger, nullable=False)
    bytes_per_day: Mapped[int] = mapped_column(BigInteger, nullable=False)
    max_http_conn: Mapped[int] = mapped_column(Integer, nullable=False)
    max_ws_conn: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
