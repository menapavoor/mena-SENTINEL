"""Validated configuration for the detection engine."""

from datetime import timedelta

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .engine import Engine, Rule


class RuleSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    window_seconds: int = Field(gt=0, le=86400)
    threshold: int = Field(gt=0)
    weight: int = Field(ge=0, le=100)

    def rule(self) -> Rule:
        return Rule(timedelta(seconds=self.window_seconds), self.threshold, self.weight)


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    port_scan: RuleSettings = RuleSettings(window_seconds=10, threshold=10, weight=50)
    connection_rate: RuleSettings = RuleSettings(window_seconds=10, threshold=50, weight=30)
    authentication: RuleSettings = RuleSettings(window_seconds=60, threshold=5, weight=40)
    authentication_enabled: bool = True
    cooldown_seconds: int = Field(default=30, ge=0, le=86400)
    retransmission_seconds: int = Field(default=3, ge=0, le=86400)
    severity_thresholds: tuple[int, int, int] = (30, 60, 80)

    @model_validator(mode="after")
    def validate_thresholds(self):
        medium, high, critical = self.severity_thresholds
        if not 0 < medium < high < critical <= 100:
            raise ValueError("severity thresholds must be increasing integers from 1 to 100")
        return self

    def engine(self) -> Engine:
        return Engine(
            self.port_scan.rule(), self.connection_rate.rule(),
            timedelta(seconds=self.cooldown_seconds), self.severity_thresholds,
            timedelta(seconds=self.retransmission_seconds),
            authentication=self.authentication.rule() if self.authentication_enabled else None,
        )
