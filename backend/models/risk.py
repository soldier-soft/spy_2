"""
Risk history models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import List, Dict, Any
from datetime import datetime, timezone
import uuid


class RiskHistoryEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    entry_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    risk_score: int
    risk_level: str
    contributing_factors: List[Dict[str, Any]] = []
    active_threats: int = 0
