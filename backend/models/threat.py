"""
Threat models for spyUSB
"""
from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any
from datetime import datetime, timezone
import uuid


class ThreatBase(BaseModel):
    model_config = ConfigDict(extra="ignore")
    threat_id: str = Field(default_factory=lambda: f"THR-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    device_id: str
    threat_type: str  # MALWARE/EXFILTRATION/SUSPICIOUS/POLICY
    threat_name: str
    risk_score: int
    severity: str  # LOW/MEDIUM/HIGH/CRITICAL
    file_name: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    file_type: Optional[str] = None  # Detected file type from magic numbers
    detection_method: str  # SIGNATURE/HEURISTIC/BEHAVIORAL/FILE_TYPE
    action_taken: str = "NONE"  # NONE/BLOCKED/QUARANTINED
    user_acknowledged: bool = False
    details: Dict[str, Any] = {}
