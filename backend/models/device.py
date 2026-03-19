"""
Device models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Optional
from datetime import datetime, timezone
import uuid


class DeviceBase(BaseModel):
    model_config = ConfigDict(extra="ignore")
    device_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12].upper())
    vendor: str
    product: str
    serial: str
    device_type: str  # USB/MTP/PTP/OTG
    capacity: str
    trust_level: str = "UNKNOWN"  # TRUSTED/UNKNOWN/SUSPICIOUS/BLOCKED
    status: str = "ACTIVE"  # ACTIVE/DISCONNECTED/BLOCKED/MONITORING
    average_risk: int = 0
    total_threats: int = 0
    connection_count: int = 1
    blacklisted: bool = False
    whitelisted: bool = False
    notes: str = ""
    first_seen: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class DeviceCreate(BaseModel):
    vendor: str
    product: str
    serial: Optional[str] = None
    device_type: str = "USB"
    capacity: str = "Unknown"


class DeviceUpdate(BaseModel):
    trust_level: Optional[str] = None
    status: Optional[str] = None
    blacklisted: Optional[bool] = None
    whitelisted: Optional[bool] = None
    notes: Optional[str] = None
