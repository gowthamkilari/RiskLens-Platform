from pydantic import BaseModel, Field, model_validator


class ModelIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    version: str = Field(min_length=1, max_length=32)
    owner: str = Field(min_length=2, max_length=64)
    use_case: str = Field(min_length=5, max_length=500)
    uses_pii: bool
    autonomy_level: int = Field(ge=1, le=3, description="1 human decides, 2 human in the loop, 3 automated")
    business_impact: int = Field(ge=1, le=3)
    external_facing: bool = False


class GroupOutcome(BaseModel):
    favourable: int = Field(ge=0)
    total: int = Field(ge=1)

    @model_validator(mode="after")
    def favourable_within_total(self):
        if self.favourable > self.total:
            raise ValueError("favourable cannot exceed total")
        return self


class MetricCheck(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    value: float = Field(allow_inf_nan=False)
    threshold: float = Field(allow_inf_nan=False)
    higher_is_better: bool = True


class ValidationIn(BaseModel):
    baseline: list[float] | None = Field(default=None, max_length=50_000)
    current: list[float] | None = Field(default=None, max_length=50_000)
    groups: dict[str, GroupOutcome] | None = None
    metric: MetricCheck | None = None

    @model_validator(mode="after")
    def at_least_one_check(self):
        if (self.baseline is None) != (self.current is None):
            raise ValueError("baseline and current must be supplied together")
        if self.groups is not None and not (2 <= len(self.groups) <= 20):
            raise ValueError("groups needs between 2 and 20 entries")
        if self.baseline is None and not self.groups and self.metric is None:
            raise ValueError("supply at least one of: baseline+current, groups, metric")
        return self
