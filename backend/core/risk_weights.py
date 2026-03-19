"""
Risk weight configuration for spyUSB
"""
from database.connection import db

# Default risk weights for various threat factors
DEFAULT_RISK_WEIGHTS = {
    "unknown_device": 30,
    "suspicious_vendor": 25,
    "executable_file": 25,
    "hidden_file": 20,
    "autorun_inf": 40,
    "bulk_operations": 30,
    "malware_hash_match": 60,
    "double_extension": 30,
    "system_folder_access": 20,
    "network_connection": 35,
    "file_rename_hide": 15,
    "script_file": 30,
    "encrypted_archive": 20,
    "known_threat_history": 45,
    "extension_mismatch": 35,
    "dangerous_mismatch": 45,
    "blacklisted_device": 50,
    "blacklisted_hash": 60,
    "blacklisted_extension": 40
}


async def get_risk_weights() -> dict:
    """Get risk weights from database or return defaults"""
    settings = await db.system_settings.find_one({"setting_key": "risk_weights"}, {"_id": 0})
    if settings:
        return settings.get("setting_value", DEFAULT_RISK_WEIGHTS)
    return DEFAULT_RISK_WEIGHTS


async def update_risk_weights(weights: dict) -> dict:
    """Update risk weights in database"""
    from datetime import datetime, timezone
    await db.system_settings.update_one(
        {"setting_key": "risk_weights"},
        {"$set": {
            "setting_value": weights, 
            "updated_at": datetime.now(timezone.utc).isoformat()
        }},
        upsert=True
    )
    return weights
