"""
File Activity API endpoints for spyUSB
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from datetime import datetime, timezone, timedelta

from database.connection import db

router = APIRouter(prefix="/activities", tags=["activities"])


@router.get("")
async def get_file_activities(
    device_id: Optional[str] = None,
    operation: Optional[str] = None,
    suspicious_only: bool = False,
    limit: int = Query(default=100, le=500)
):
    """Get file activities with optional filters"""
    query = {}
    if device_id:
        query["device_id"] = device_id
    if operation:
        query["operation"] = operation
    if suspicious_only:
        query["is_suspicious"] = True
    
    activities = await db.file_activities.find(query, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"activities": activities, "total": len(activities)}


@router.get("/recent")
async def get_recent_activities(limit: int = Query(default=20, le=50)):
    """Get most recent file activities"""
    activities = await db.file_activities.find({}, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"activities": activities}


@router.get("/stats")
async def get_activity_stats():
    """Get file activity statistics"""
    # Counts by operation
    pipeline = [
        {"$group": {"_id": "$operation", "count": {"$sum": 1}}}
    ]
    operation_stats = await db.file_activities.aggregate(pipeline).to_list(20)
    
    # Suspicious count
    suspicious_count = await db.file_activities.count_documents({"is_suspicious": True})
    
    # Total count
    total = await db.file_activities.count_documents({})
    
    # Recent activity count (last hour)
    one_hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    recent_count = await db.file_activities.count_documents({"timestamp": {"$gte": one_hour_ago}})
    
    return {
        "total": total,
        "suspicious": suspicious_count,
        "recent_hour": recent_count,
        "by_operation": {item["_id"]: item["count"] for item in operation_stats if item["_id"]}
    }


@router.get("/device/{device_id}")
async def get_device_activities(device_id: str, limit: int = Query(default=50, le=200)):
    """Get file activities for a specific device"""
    activities = await db.file_activities.find(
        {"device_id": device_id}, 
        {"_id": 0}
    ).sort("timestamp", -1).to_list(limit)
    return {"activities": activities, "device_id": device_id}


@router.delete("/clear")
async def clear_activities(device_id: Optional[str] = None):
    """Clear file activity history"""
    if device_id:
        result = await db.file_activities.delete_many({"device_id": device_id})
    else:
        result = await db.file_activities.delete_many({})
    
    return {"message": f"Cleared {result.deleted_count} activities"}
