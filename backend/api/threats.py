"""
Threat API endpoints for spyUSB
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Optional

from database.connection import db
from utils.helpers import create_audit_log

router = APIRouter(prefix="/threats", tags=["threats"])


@router.get("")
async def get_threats(
    severity: Optional[str] = None,
    threat_type: Optional[str] = None,
    device_id: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    limit: int = Query(default=50, le=200)
):
    """Get all threats with optional filters"""
    query = {}
    if severity:
        query["severity"] = severity
    if threat_type:
        query["threat_type"] = threat_type
    if device_id:
        query["device_id"] = device_id
    if acknowledged is not None:
        query["user_acknowledged"] = acknowledged
    
    threats = await db.threats.find(query, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"threats": threats, "total": len(threats)}


@router.get("/recent")
async def get_recent_threats(limit: int = Query(default=10, le=50)):
    """Get most recent threats"""
    threats = await db.threats.find({}, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"threats": threats}


@router.get("/stats")
async def get_threat_stats():
    """Get threat statistics"""
    # Counts by severity
    pipeline = [
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
    ]
    severity_stats = await db.threats.aggregate(pipeline).to_list(10)
    
    # Counts by type
    pipeline = [
        {"$group": {"_id": "$threat_type", "count": {"$sum": 1}}}
    ]
    type_stats = await db.threats.aggregate(pipeline).to_list(10)
    
    total = await db.threats.count_documents({})
    unacknowledged = await db.threats.count_documents({"user_acknowledged": False})
    
    return {
        "total": total,
        "unacknowledged": unacknowledged,
        "by_severity": {item["_id"]: item["count"] for item in severity_stats if item["_id"]},
        "by_type": {item["_id"]: item["count"] for item in type_stats if item["_id"]}
    }


@router.get("/{threat_id}")
async def get_threat(threat_id: str):
    """Get a specific threat"""
    threat = await db.threats.find_one({"threat_id": threat_id}, {"_id": 0})
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")
    return threat


@router.post("/{threat_id}/acknowledge")
async def acknowledge_threat(threat_id: str):
    """Acknowledge a threat"""
    result = await db.threats.update_one(
        {"threat_id": threat_id},
        {"$set": {"user_acknowledged": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Threat not found")
    
    await create_audit_log("THREAT_ACKNOWLEDGED", "THREAT", threat_id)
    return {"message": "Threat acknowledged", "threat_id": threat_id}


@router.post("/{threat_id}/resolve")
async def resolve_threat(threat_id: str):
    """Resolve a threat"""
    result = await db.threats.update_one(
        {"threat_id": threat_id},
        {"$set": {"action_taken": "RESOLVED", "user_acknowledged": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Threat not found")
    
    await create_audit_log("THREAT_RESOLVED", "THREAT", threat_id)
    return {"message": "Threat resolved", "threat_id": threat_id}
