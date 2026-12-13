from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class AIModel(Base):
    __tablename__ = "ai_models"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), index=True)
    version: Mapped[str] = mapped_column(String(32))
    owner: Mapped[str] = mapped_column(String(64))
    use_case: Mapped[str] = mapped_column(String(500))
    uses_pii: Mapped[bool] = mapped_column(Boolean)
    autonomy_level: Mapped[int] = mapped_column(Integer)
    business_impact: Mapped[int] = mapped_column(Integer)
    external_facing: Mapped[bool] = mapped_column(Boolean)
    tier: Mapped[str] = mapped_column(String(8), index=True)
    status: Mapped[str] = mapped_column(String(20), default="registered", index=True)
    registered_by: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)

    validations: Mapped[list["Validation"]] = relationship(
        back_populates="model", cascade="all, delete-orphan", order_by="Validation.id")


class Validation(Base):
    __tablename__ = "validations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_id: Mapped[int] = mapped_column(ForeignKey("ai_models.id", ondelete="CASCADE"), index=True)
    run_by: Mapped[str] = mapped_column(String(64))
    run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    result: Mapped[str] = mapped_column(String(8))
    psi: Mapped[float | None] = mapped_column(Float, nullable=True)
    disparate_impact_ratio: Mapped[float | None] = mapped_column(Float, nullable=True)
    findings: Mapped[str] = mapped_column(Text)

    model: Mapped[AIModel] = relationship(back_populates="validations")
