"""SQLAlchemy ORM models for alert storage."""

from datetime import datetime, timezone

from sqlalchemy import Float, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base class for all database models."""

    pass


class Alert(Base):
    """Alert record capturing multi-source risk fusion results."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    source_ip: Mapped[str] = mapped_column(String(45), index=True)
    network_risk: Mapped[float] = mapped_column(Float)
    log_risk: Mapped[float] = mapped_column(Float)
    threat_risk: Mapped[float] = mapped_column(Float)
    final_risk: Mapped[float] = mapped_column(Float, index=True)
    explanation: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        """String representation for debugging."""
        return (
            f"<Alert(id={self.id}, timestamp={self.timestamp}, "
            f"source_ip={self.source_ip!r}, final_risk={self.final_risk})>"
        )
