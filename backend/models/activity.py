"""
File Activity models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any
from datetime import datetime, timezone
import uuid


class FileActivity(BaseModel):
    model_config = ConfigDict(extra="ignore")
    activity_id: str = Field(default_factory=lambda: f"ACT-{str(uuid.uuid4())[:8].upper()}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    device_id: str
    device_name: str = ""
    operation: str  # CREATE/UPDATE/MODIFY/COPY/PASTE/DELETE/RENAME/MOVE
    file_name: str
    file_path: str
    file_extension: str = ""
    file_size: int = 0  # in bytes
    file_type_detected: Optional[str] = None  # Detected via magic numbers
    old_path: Optional[str] = None  # for rename/move operations
    is_suspicious: bool = False
    risk_contribution: int = 0
    details: Dict[str, Any] = {}
