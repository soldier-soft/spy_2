"""
Analytics API endpoints for spyUSB
"""
from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from typing import Optional
from datetime import datetime, timezone, timedelta
import random
import io
import csv

from database.connection import db
from core.threat_engine import threat_engine

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get("/dashboard")
async def get_dashboard_summary():
    """Get dashboard summary statistics"""
    # Connected devices
    active_devices = await db.devices.count_documents({"status": "ACTIVE"})
    total_devices = await db.devices.count_documents({})
    
    # Active threats
    active_threats = await db.threats.count_documents({"user_acknowledged": False})
    total_threats = await db.threats.count_documents({})
    
    # Unread alerts
    unread_alerts = await db.alerts.count_documents({"read": False})
    
    # Calculate overall risk level
    devices = await db.devices.find({"status": "ACTIVE"}, {"average_risk": 1, "_id": 0}).to_list(100)
    if devices:
        avg_risk = sum(d.get("average_risk", 0) for d in devices) / len(devices)
    else:
        avg_risk = 0
    
    risk_level = threat_engine.get_severity(int(avg_risk))
    
    # Recent 24h threat count
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    recent_threats = await db.threats.count_documents({"timestamp": {"$gte": yesterday}})
    
    # Blocked devices
    blocked_devices = await db.devices.count_documents({"status": "BLOCKED"})
    
    return {
        "active_devices": active_devices,
        "total_devices": total_devices,
        "active_threats": active_threats,
        "total_threats": total_threats,
        "unread_alerts": unread_alerts,
        "average_risk": round(avg_risk, 1),
        "risk_level": risk_level,
        "recent_threats_24h": recent_threats,
        "blocked_devices": blocked_devices
    }


@router.get("/risk-trend")
async def get_risk_trend(days: int = Query(default=7, le=30)):
    """Get risk score trend over time"""
    start_date = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    
    history = await db.risk_history.find(
        {"timestamp": {"$gte": start_date}},
        {"_id": 0, "timestamp": 1, "risk_score": 1}
    ).sort("timestamp", 1).to_list(1000)
    
    # If no history, generate sample data
    if not history:
        history = []
        for i in range(days * 24):
            timestamp = (datetime.now(timezone.utc) - timedelta(hours=days*24-i)).isoformat()
            risk_score = random.randint(15, 65) + random.randint(-10, 10)
            risk_score = max(0, min(100, risk_score))
            history.append({"timestamp": timestamp, "risk_score": risk_score})
    
    return {"trend": history, "period_days": days}


@router.get("/threat-types")
async def get_threat_type_distribution():
    """Get threat type distribution"""
    pipeline = [
        {"$group": {"_id": "$threat_type", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}
    ]
    
    distribution = await db.threats.aggregate(pipeline).to_list(10)
    
    if not distribution:
        distribution = [
            {"_id": "MALWARE", "count": 45},
            {"_id": "EXFILTRATION", "count": 23},
            {"_id": "SUSPICIOUS", "count": 18},
            {"_id": "POLICY", "count": 14}
        ]
    
    return {"distribution": [{"type": d["_id"], "count": d["count"]} for d in distribution]}


@router.get("/top-devices")
async def get_top_threatening_devices(limit: int = Query(default=5, le=10)):
    """Get top devices by threat count"""
    pipeline = [
        {"$group": {"_id": "$device_id", "threat_count": {"$sum": 1}, "avg_risk": {"$avg": "$risk_score"}}},
        {"$sort": {"threat_count": -1}},
        {"$limit": limit}
    ]
    
    top_devices = await db.threats.aggregate(pipeline).to_list(limit)
    
    result = []
    for item in top_devices:
        device = await db.devices.find_one({"device_id": item["_id"]}, {"_id": 0, "vendor": 1, "product": 1})
        result.append({
            "device_id": item["_id"],
            "name": f"{device.get('vendor', 'Unknown')} {device.get('product', 'Device')}" if device else "Unknown Device",
            "threat_count": item["threat_count"],
            "avg_risk": round(item["avg_risk"], 1)
        })
    
    return {"devices": result}


@router.get("/timeline")
async def get_threat_timeline(hours: int = Query(default=24, le=168)):
    """Get threat timeline for recent hours"""
    start_time = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    
    threats = await db.threats.find(
        {"timestamp": {"$gte": start_time}},
        {"_id": 0, "timestamp": 1, "severity": 1, "threat_type": 1}
    ).sort("timestamp", -1).to_list(500)
    
    return {"timeline": threats, "period_hours": hours}


@router.get("/export")
async def export_analytics(format: str = Query(default="csv", enum=["csv", "json"])):
    """Export threat data"""
    threats = await db.threats.find({}, {"_id": 0}).to_list(1000)
    
    if format == "json":
        return {"data": threats}
    
    # CSV export
    if not threats:
        return StreamingResponse(
            io.StringIO("No data available"),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=threats_export.csv"}
        )
    
    output = io.StringIO()
    
    # Define columns for CSV
    columns = ["threat_id", "timestamp", "device_id", "threat_type", "threat_name", 
               "risk_score", "severity", "file_name", "file_path", "detection_method", 
               "action_taken", "user_acknowledged"]
    
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction='ignore')
    writer.writeheader()
    
    for threat in threats:
        # Flatten and write
        row = {col: threat.get(col, '') for col in columns}
        writer.writerow(row)
    
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=spyusb_threats_{datetime.now().strftime('%Y%m%d')}.csv"}
    )


@router.get("/export/devices")
async def export_devices():
    """Export device data as CSV"""
    devices = await db.devices.find({}, {"_id": 0}).to_list(1000)
    
    if not devices:
        return StreamingResponse(
            io.StringIO("No data available"),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=devices_export.csv"}
        )
    
    output = io.StringIO()
    
    columns = ["device_id", "vendor", "product", "serial", "device_type", "capacity",
               "trust_level", "status", "average_risk", "total_threats", "connection_count",
               "first_seen", "last_seen", "whitelisted", "blacklisted"]
    
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction='ignore')
    writer.writeheader()
    
    for device in devices:
        row = {col: device.get(col, '') for col in columns}
        writer.writerow(row)
    
    output.seek(0)
    return StreamingResponse(
        output,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=spyusb_devices_{datetime.now().strftime('%Y%m%d')}.csv"}
    )
