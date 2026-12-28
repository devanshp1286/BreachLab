"""SQLAlchemy declarative base for BreachLab models."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Shared declarative base for all BreachLab ORM models."""
