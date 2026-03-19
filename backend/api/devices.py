"""
Device API endpoints for spyUSB
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from datetime import datetime, timezone
import random

from database.connection import db
from models.device import DeviceBase, DeviceCreate, DeviceUpdate
from core.threat_engine import threat_engine
from core.websocket_manager import manager
from utils.helpers import create_audit_log

router = APIRouter(prefix="/devices", tags=["devices"])


@router.get("")
async def get_devices(
    status: Optional[str] = None,
    trust_level: Optional[str] = None,
    limit: int = Query(default=50, le=100)
):
    """Get all devices with optional filters"""
    query = {}
    if status:
        query["status"] = status
    if trust_level:
        query["trust_level"] = trust_level
    
    devices = await db.devices.find(query, {"_id": 0}).sort("last_seen", -1).to_list(limit)
    return {"devices": devices, "total": len(devices)}


@router.get("/{device_id}")
async def get_device(device_id: str):
    """Get a specific device by ID"""
    device = await db.devices.find_one({"device_id": device_id}, {"_id": 0})
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


@router.post("")
async def create_device(device_data: DeviceCreate):
    """Create or update a device"""
    # Check whitelist/blacklist
    whitelist_entry = await db.whitelist_blacklist.find_one({
        "entry_type": "WHITELIST",
        "target_type": "DEVICE",
        "value": device_data.serial
    })
    blacklist_entry = await db.whitelist_blacklist.find_one({
        "entry_type": "BLACKLIST",
        "target_type": "DEVICE", 
        "value": device_data.serial
    })
    
    # Check if device exists
    existing = await db.devices.find_one({"serial": device_data.serial}, {"_id": 0}) if device_data.serial else None
    
    if existing:
        # Update existing device
        update_data = {
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "status": "ACTIVE"
        }
        
        # Apply whitelist/blacklist rules
        if blacklist_entry:
            update_data["trust_level"] = "BLOCKED"
            update_data["status"] = "BLOCKED"
            update_data["blacklisted"] = True
        elif whitelist_entry:
            update_data["trust_level"] = "TRUSTED"
            update_data["whitelisted"] = True
        
        await db.devices.update_one(
            {"serial": device_data.serial},
            {"$set": update_data, "$inc": {"connection_count": 1}}
        )
        device = await db.devices.find_one({"serial": device_data.serial}, {"_id": 0})
        is_new = False
    else:
        # Create new device
        device = DeviceBase(
            vendor=device_data.vendor,
            product=device_data.product,
            serial=device_data.serial or ''.join(random.choices('0123456789ABCDEF', k=16)),
            device_type=device_data.device_type,
            capacity=device_data.capacity
        )
        device_dict = device.model_dump()
        
        # Analyze device risk
        analysis = threat_engine.analyze_device(device_dict, is_new=True)
        device_dict["average_risk"] = analysis["risk_score"]
        
        # Apply whitelist/blacklist rules
        if blacklist_entry:
            device_dict["trust_level"] = "BLOCKED"
            device_dict["status"] = "BLOCKED"
            device_dict["blacklisted"] = True
        elif whitelist_entry:
            device_dict["trust_level"] = "TRUSTED"
            device_dict["whitelisted"] = True
        
        await db.devices.insert_one(device_dict.copy())
        device = await db.devices.find_one({"device_id": device_dict["device_id"]}, {"_id": 0})
        is_new = True
    
    # Broadcast device connection
    await manager.broadcast({
        "type": "DEVICE_CONNECTED",
        "data": {
            "device_id": device["device_id"],
            "name": f"{device['vendor']} {device['product']}",
            "device_type": device["device_type"],
            "risk_score": device.get("average_risk", 0),
            "trust_level": device["trust_level"],
            "is_new": is_new
        }
    })
    
    await create_audit_log("DEVICE_CONNECTED", "DEVICE", device["device_id"], {"is_new": is_new})
    
    return device


@router.patch("/{device_id}")
async def update_device(device_id: str, update: DeviceUpdate):
    """Update a device"""
    update_data = {k: v for k, v in update.model_dump().items() if v is not None}
    if not update_data:
        raise HTTPException(status_code=400, detail="No update data provided")
    
    result = await db.devices.update_one(
        {"device_id": device_id},
        {"$set": update_data}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    device = await db.devices.find_one({"device_id": device_id}, {"_id": 0})
    
    await manager.broadcast({
        "type": "DEVICE_UPDATED",
        "data": device
    })
    
    await create_audit_log("DEVICE_UPDATED", "DEVICE", device_id, update_data)
    
    return device


@router.post("/{device_id}/approve")
async def approve_device(device_id: str):
    """Approve a device (set to TRUSTED)"""
    result = await db.devices.update_one(
        {"device_id": device_id},
        {"$set": {"trust_level": "TRUSTED", "status": "ACTIVE"}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await manager.broadcast({
        "type": "DEVICE_APPROVED",
        "data": {"device_id": device_id}
    })
    
    await create_audit_log("DEVICE_APPROVED", "DEVICE", device_id)
    return {"message": "Device approved", "device_id": device_id}


@router.post("/{device_id}/block")
async def block_device(device_id: str):
    """Block a device"""
    result = await db.devices.update_one(
        {"device_id": device_id},
        {"$set": {"trust_level": "BLOCKED", "status": "BLOCKED", "blacklisted": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await manager.broadcast({
        "type": "DEVICE_BLOCKED",
        "data": {"device_id": device_id}
    })
    
    await create_audit_log("DEVICE_BLOCKED", "DEVICE", device_id)
    return {"message": "Device blocked", "device_id": device_id}


@router.post("/{device_id}/monitor")
async def monitor_device(device_id: str):
    """Set device to monitoring mode"""
    result = await db.devices.update_one(
        {"device_id": device_id},
        {"$set": {"trust_level": "SUSPICIOUS", "status": "MONITORING"}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await manager.broadcast({
        "type": "DEVICE_MONITORING",
        "data": {"device_id": device_id}
    })
    
    await create_audit_log("DEVICE_MONITORING", "DEVICE", device_id)
    return {"message": "Device set to monitoring mode", "device_id": device_id}


@router.delete("/{device_id}")
async def delete_device(device_id: str):
    """Delete a device"""
    result = await db.devices.delete_one({"device_id": device_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await create_audit_log("DEVICE_DELETED", "DEVICE", device_id)
    return {"message": "Device deleted", "device_id": device_id}
