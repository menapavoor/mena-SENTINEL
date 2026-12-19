"""Member 3 recommendation contract and an inert demonstration receiver."""

from ipaddress import IPv4Address, IPv6Address
import json
import sys
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: UUID
    source_ip: IPv4Address | IPv6Address
    risk_score: int = Field(ge=0, le=100)
    evidence: dict
    suggested_duration_seconds: int = Field(ge=0, le=1800)
    policy_validation_required: Literal[True] = True
    simulation_only: bool


def recommendation(alert: dict) -> Recommendation:
    score = alert["risk"]["score"]
    duration = 1800 if score >= 80 else 900 if score >= 60 else 300 if score >= 30 else 0
    if alert["status"] in {"Resolved", "False positive"}:
        duration = 0
    return Recommendation(
        alert_id=alert["alert_id"], source_ip=alert["source_ip"], risk_score=score,
        evidence=alert["evidence"], suggested_duration_seconds=duration,
        simulation_only=alert["data_source"].startswith("simulation:"),
    )


def mock_receive(payload: Recommendation) -> dict:
    return {"receiver": "mock", "disposition": "received_for_policy_review",
            "applied": False, "recommendation": payload.model_dump(mode="json")}


if __name__ == "__main__":
    print(json.dumps(mock_receive(Recommendation.model_validate_json(sys.stdin.read()))))
