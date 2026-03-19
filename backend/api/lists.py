"""
Whitelist/Blacklist API endpoints for spyUSB
"""
from fastapi import APIRouter, HTTPException

from database.connection import db
from models.settings import WhitelistBlacklistEntry
from utils.helpers import create_audit_log

router = APIRouter(tags=["lists"])


# ============== WHITELIST ==============

@router.get("/whitelist")
async def get_whitelist():
    """Get all whitelist entries"""
    entries = await db.whitelist_blacklist.find({"entry_type": "WHITELIST"}, {"_id": 0}).to_list(100)
    return {"entries": entries}


@router.post("/whitelist")
async def add_to_whitelist(target_type: str, value: str, reason: str = ""):
    """Add an entry to whitelist"""
    entry = WhitelistBlacklistEntry(
        entry_type="WHITELIST",
        target_type=target_type,
        value=value,
        reason=reason
    )
    await db.whitelist_blacklist.insert_one(entry.model_dump())
    
    # If it's a device, update the device record
    if target_type == "DEVICE":
        await db.devices.update_one(
            {"device_id": value},
            {"$set": {"whitelisted": True, "blacklisted": False, "trust_level": "TRUSTED"}}
        )
    
    await create_audit_log("WHITELIST_ADD", target_type, value, {"reason": reason})
    return {"message": "Added to whitelist", "entry": entry.model_dump()}


@router.delete("/whitelist/{entry_id}")
async def remove_from_whitelist(entry_id: str):
    """Remove an entry from whitelist"""
    entry = await db.whitelist_blacklist.find_one({"entry_id": entry_id}, {"_id": 0})
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")
    
    await db.whitelist_blacklist.delete_one({"entry_id": entry_id})
    
    # Update device if applicable
    if entry.get("target_type") == "DEVICE":
        await db.devices.update_one(
            {"device_id": entry.get("value")},
            {"$set": {"whitelisted": False}}
        )
    
    return {"message": "Removed from whitelist"}


# ============== BLACKLIST ==============

@router.get("/blacklist")
async def get_blacklist():
    """Get all blacklist entries"""
    entries = await db.whitelist_blacklist.find({"entry_type": "BLACKLIST"}, {"_id": 0}).to_list(100)
    return {"entries": entries}


@router.post("/blacklist")
async def add_to_blacklist(target_type: str, value: str, reason: str = ""):
    """Add an entry to blacklist"""
    entry = WhitelistBlacklistEntry(
        entry_type="BLACKLIST",
        target_type=target_type,
        value=value,
        reason=reason
    )
    await db.whitelist_blacklist.insert_one(entry.model_dump())
    
    # If it's a device, update and block
    if target_type == "DEVICE":
        await db.devices.update_one(
            {"device_id": value},
            {"$set": {"blacklisted": True, "whitelisted": False, "trust_level": "BLOCKED", "status": "BLOCKED"}}
        )
    
    await create_audit_log("BLACKLIST_ADD", target_type, value, {"reason": reason})
    return {"message": "Added to blacklist", "entry": entry.model_dump()}


@router.delete("/blacklist/{entry_id}")
async def remove_from_blacklist(entry_id: str):
    """Remove an entry from blacklist"""
    entry = await db.whitelist_blacklist.find_one({"entry_id": entry_id}, {"_id": 0})
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")
    
    await db.whitelist_blacklist.delete_one({"entry_id": entry_id})
    
    # Update device if applicable
    if entry.get("target_type") == "DEVICE":
        await db.devices.update_one(
            {"device_id": entry.get("value")},
            {"$set": {"blacklisted": False, "status": "ACTIVE"}}
        )
    
    return {"message": "Removed from blacklist"}


# ============== AUDIT LOGS ==============

@router.get("/audit-logs")
async def get_audit_logs(limit: int = 50):
    """Get audit log entries"""
    logs = await db.audit_logs.find({}, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"logs": logs}
