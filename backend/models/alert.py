"""
Alert models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Optional
from datetime import datetime, timezone
import uuid


class AlertBase(BaseModel):
    model_config = ConfigDict(extra="ignore")
    alert_id: str = Field(default_factory=lambda: f"ALT-{str(uuid.uuid4())[:8].upper()}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    priority: int  # 1-5 (1=Info, 5=Critical)
    title: str
    message: str
    threat_id: Optional[str] = None
    device_id: Optional[str] = None
    read: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[str] = None
