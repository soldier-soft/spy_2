"""
Settings and List models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Any
from datetime import datetime, timezone
import uuid


class SystemSettings(BaseModel):
    model_config = ConfigDict(extra="ignore")
    setting_key: str
    setting_value: Any
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class WhitelistBlacklistEntry(BaseModel):
    model_config = ConfigDict(extra="ignore")
    entry_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    entry_type: str  # WHITELIST/BLACKLIST
    target_type: str  # DEVICE/FILE_HASH/IP/SIGNATURE/FILE_EXTENSION
    value: str
    reason: str = ""
    added_by: str = "system"
    added_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None
