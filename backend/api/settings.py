"""
Settings API endpoints for spyUSB
"""
from fastapi import APIRouter
from typing import Dict, Any
from datetime import datetime, timezone

from database.connection import db
from core.risk_weights import DEFAULT_RISK_WEIGHTS
from utils.helpers import create_audit_log

router = APIRouter(prefix="/settings", tags=["settings"])


@router.get("")
async def get_settings():
    """Get all system settings"""
    settings = await db.system_settings.find({}, {"_id": 0}).to_list(100)
    if not settings:
        return {
            "risk_weights": DEFAULT_RISK_WEIGHTS,
            "auto_scan": True,
            "real_time_monitoring": True,
            "auto_block_critical": False,
            "store_history_days": 30,
            "alert_thresholds": {
                "low": 20,
                "medium": 50,
                "high": 80,
                "critical": 100
            }
        }
    return {s["setting_key"]: s["setting_value"] for s in settings}


@router.put("")
async def update_settings(settings: Dict[str, Any]):
    """Update system settings"""
    for key, value in settings.items():
        await db.system_settings.update_one(
            {"setting_key": key},
            {"$set": {"setting_value": value, "updated_at": datetime.now(timezone.utc).isoformat()}},
            upsert=True
        )
    
    await create_audit_log("SETTINGS_UPDATED", "SETTINGS", "system", settings)
    return {"message": "Settings updated", "settings": settings}


@router.get("/risk-weights")
async def get_risk_weights_endpoint():
    """Get risk weight configuration"""
    settings = await db.system_settings.find_one({"setting_key": "risk_weights"}, {"_id": 0})
    if settings:
        return {"weights": settings.get("setting_value", DEFAULT_RISK_WEIGHTS)}
    return {"weights": DEFAULT_RISK_WEIGHTS}


@router.put("/risk-weights")
async def update_risk_weights(weights: Dict[str, int]):
    """Update risk weight configuration"""
    await db.system_settings.update_one(
        {"setting_key": "risk_weights"},
        {"$set": {"setting_value": weights, "updated_at": datetime.now(timezone.utc).isoformat()}},
        upsert=True
    )
    return {"message": "Risk weights updated", "weights": weights}
