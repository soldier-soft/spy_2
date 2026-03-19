"""
Alert API endpoints for spyUSB
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from datetime import datetime, timezone

from database.connection import db

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("")
async def get_alerts(
    read: Optional[bool] = None,
    priority: Optional[int] = None,
    limit: int = Query(default=50, le=100)
):
    """Get all alerts with optional filters"""
    query = {}
    if read is not None:
        query["read"] = read
    if priority:
        query["priority"] = priority
    
    alerts = await db.alerts.find(query, {"_id": 0}).sort("timestamp", -1).to_list(limit)
    return {"alerts": alerts, "total": len(alerts)}


@router.get("/unread")
async def get_unread_alerts(limit: int = Query(default=20, le=50)):
    """Get unread alerts sorted by priority"""
    alerts = await db.alerts.find({"read": False}, {"_id": 0}).sort("priority", -1).to_list(limit)
    return {"alerts": alerts, "count": len(alerts)}


@router.post("/{alert_id}/read")
async def mark_alert_read(alert_id: str):
    """Mark an alert as read"""
    result = await db.alerts.update_one(
        {"alert_id": alert_id},
        {"$set": {"read": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert marked as read", "alert_id": alert_id}


@router.post("/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str):
    """Acknowledge an alert"""
    result = await db.alerts.update_one(
        {"alert_id": alert_id},
        {"$set": {
            "read": True,
            "acknowledged_by": "user",
            "acknowledged_at": datetime.now(timezone.utc).isoformat()
        }}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert acknowledged", "alert_id": alert_id}


@router.delete("/{alert_id}")
async def delete_alert(alert_id: str):
    """Delete an alert"""
    result = await db.alerts.delete_one({"alert_id": alert_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"message": "Alert deleted", "alert_id": alert_id}
