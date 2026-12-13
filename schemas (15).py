from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

Category = Literal["operational", "financial", "compliance", "technology",
                   "strategic", "third_party", "ai_model"]
Status = Literal["open", "mitigating", "accepted", "closed"]
ControlType = Literal["preventive", "detective", "corrective"]
Effectiveness = Literal["effective", "partially_effective", "ineffective", "untested"]


class RiskIn(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    category: Category
    owner: str | None = Field(default=None, max_length=64)
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    status: Status = "open"


class RiskUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    category: Category | None = None
    owner: str | None = Field(default=None, max_length=64)
    likelihood: int | None = Field(default=None, ge=1, le=5)
    impact: int | None = Field(default=None, ge=1, le=5)
    status: Status | None = None


class ControlIn(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    control_type: ControlType
    owner: str | None = Field(default=None, max_length=64)
    effectiveness: Effectiveness = "untested"
    last_tested: date | None = None
    test_frequency_days: int = Field(default=90, ge=7, le=730)


class ControlUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=3, max_length=200)
    control_type: ControlType | None = None
    owner: str | None = Field(default=None, max_length=64)
    effectiveness: Effectiveness | None = None
    last_tested: date | None = None
    test_frequency_days: int | None = Field(default=None, ge=7, le=730)
