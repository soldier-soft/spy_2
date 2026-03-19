"""
Audit log models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Dict, Any
from datetime import datetime, timezone
import uuid


class AuditLogEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    log_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    user: str = "system"
    action: str
    target_type: str
    target_id: str
    details: Dict[str, Any] = {}
    ip_address: str = "127.0.0.1"
