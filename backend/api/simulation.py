"""
Simulation API endpoints for spyUSB
For demo and testing purposes
"""
from fastapi import APIRouter, Query, HTTPException
from typing import Optional
from datetime import datetime, timezone
import random
import asyncio
import hashlib

from database.connection import db
from models.device import DeviceBase
from models.alert import AlertBase
from models.risk import RiskHistoryEntry
from core.simulator import simulator
from core.threat_engine import threat_engine
from core.websocket_manager import manager

router = APIRouter(prefix="/simulation", tags=["simulation"])


@router.post("/device")
async def simulate_device_connection():
    """Simulate a new device connection"""
    device_data = simulator.generate_device()
    
    # Check if device exists
    existing = await db.devices.find_one({"serial": device_data["serial"]}, {"_id": 0})
    
    if existing:
        await db.devices.update_one(
            {"serial": device_data["serial"]},
            {"$set": {"last_seen": datetime.now(timezone.utc).isoformat(), "status": "ACTIVE"},
             "$inc": {"connection_count": 1}}
        )
        device_data = await db.devices.find_one({"serial": device_data["serial"]}, {"_id": 0})
        is_new = False
    else:
        # Analyze device
        analysis = threat_engine.analyze_device(device_data, is_new=True)
        device_data["average_risk"] = analysis["risk_score"]
        device_id = device_data["device_id"]
        await db.devices.insert_one(device_data.copy())
        device_data = await db.devices.find_one({"device_id": device_id}, {"_id": 0})
        is_new = True
    
    # Broadcast
    await manager.broadcast({
        "type": "DEVICE_CONNECTED",
        "data": {
            "device_id": device_data["device_id"],
            "name": f"{device_data['vendor']} {device_data['product']}",
            "device_type": device_data["device_type"],
            "risk_score": device_data.get("average_risk", 0),
            "trust_level": device_data["trust_level"],
            "is_new": is_new
        }
    })
    
    return {"message": "Device simulated", "device": device_data}


@router.post("/threat")
async def simulate_threat(device_id: Optional[str] = None):
    """Simulate a threat detection"""
    # Get a device to attach threat to
    if not device_id:
        device = await db.devices.find_one({"status": "ACTIVE"}, {"_id": 0})
        if not device:
            # Create a device first
            device_data = simulator.generate_device()
            device_id_new = device_data["device_id"]
            await db.devices.insert_one(device_data.copy())
            device = await db.devices.find_one({"device_id": device_id_new}, {"_id": 0})
        device_id = device["device_id"]
    
    # Generate threat
    threat_data = simulator.generate_threat(device_id)
    threat_id = threat_data["threat_id"]
    await db.threats.insert_one(threat_data.copy())
    threat_data = await db.threats.find_one({"threat_id": threat_id}, {"_id": 0})
    
    # Update device threat count and risk
    await db.devices.update_one(
        {"device_id": device_id},
        {
            "$inc": {"total_threats": 1},
            "$set": {"average_risk": threat_data["risk_score"]}
        }
    )
    
    # Create alert
    priority = {"LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}.get(threat_data["severity"], 3)
    alert = AlertBase(
        priority=priority,
        title=f"{threat_data['severity']} Threat Detected",
        message=f"{threat_data['threat_name']} detected on device {device_id}",
        threat_id=threat_data["threat_id"],
        device_id=device_id
    )
    alert_dict = alert.model_dump()
    await db.alerts.insert_one(alert_dict.copy())
    
    # Broadcast threat
    await manager.broadcast({
        "type": "THREAT_DETECTED",
        "data": {
            "threat_id": threat_data["threat_id"],
            "device_id": device_id,
            "threat_type": threat_data["threat_type"],
            "severity": threat_data["severity"],
            "risk_score": threat_data["risk_score"],
            "message": f"{threat_data['threat_name']} detected"
        }
    })
    
    # Broadcast alert
    await manager.broadcast({
        "type": "ALERT",
        "data": alert_dict
    })
    
    # Add to risk history
    risk_entry = RiskHistoryEntry(
        device_id=device_id,
        risk_score=threat_data["risk_score"],
        risk_level=threat_data["severity"],
        contributing_factors=[{"factor": threat_data["threat_type"], "weight": threat_data["risk_score"]}],
        active_threats=1
    )
    await db.risk_history.insert_one(risk_entry.model_dump().copy())
    
    return {"message": "Threat simulated", "threat": threat_data, "alert": alert_dict}


@router.post("/activity")
async def simulate_file_activity(device_id: Optional[str] = None):
    """Simulate a file activity on a device"""
    # Get a device to attach activity to
    if not device_id:
        device = await db.devices.find_one({"status": "ACTIVE"}, {"_id": 0})
        if not device:
            raise HTTPException(status_code=404, detail="No active devices found. Please connect a device first.")
        device_id = device["device_id"]
        device_name = f"{device.get('vendor', '')} {device.get('product', '')}"
    else:
        device = await db.devices.find_one({"device_id": device_id}, {"_id": 0})
        if not device:
            raise HTTPException(status_code=404, detail="Device not found")
        device_name = f"{device.get('vendor', '')} {device.get('product', '')}"
    
    # Generate file activity
    activity_data = simulator.generate_file_activity(device_id, device_name)
    activity_id = activity_data["activity_id"]
    
    # Save to database
    await db.file_activities.insert_one(activity_data.copy())
    activity_data = await db.file_activities.find_one({"activity_id": activity_id}, {"_id": 0})
    
    # Update device's file count
    await db.devices.update_one(
        {"device_id": device_id},
        {"$inc": {"total_files_accessed": 1}}
    )
    
    # Broadcast the file activity
    await manager.broadcast({
        "type": "FILE_ACTIVITY",
        "data": activity_data
    })
    
    # If suspicious, also broadcast an alert
    if activity_data.get("is_suspicious"):
        alert = AlertBase(
            priority=3,
            title=f"Suspicious File Activity",
            message=f"Suspicious {activity_data['operation']} operation: {activity_data['file_name']} on {device_name}",
            device_id=device_id
        )
        alert_dict = alert.model_dump()
        await db.alerts.insert_one(alert_dict.copy())
        
        await manager.broadcast({
            "type": "ALERT",
            "data": alert_dict
        })
    
    return {"message": "Activity simulated", "activity": activity_data}


@router.post("/bulk-activity")
async def simulate_bulk_file_activity(count: int = Query(default=5, le=20)):
    """Simulate multiple file activities"""
    device = await db.devices.find_one({"status": "ACTIVE"}, {"_id": 0})
    if not device:
        raise HTTPException(status_code=404, detail="No active devices found")
    
    device_id = device["device_id"]
    device_name = f"{device.get('vendor', '')} {device.get('product', '')}"
    
    activities = []
    for _ in range(count):
        activity_data = simulator.generate_file_activity(device_id, device_name)
        await db.file_activities.insert_one(activity_data.copy())
        activities.append(activity_data)
        
        # Small delay to create different timestamps
        await asyncio.sleep(0.1)
        
        # Broadcast each activity
        await manager.broadcast({
            "type": "FILE_ACTIVITY",
            "data": activity_data
        })
    
    return {"message": f"Simulated {count} file activities", "activities": activities}


@router.post("/disconnect/{device_id}")
async def simulate_device_disconnect(device_id: str):
    """Simulate device disconnection"""
    result = await db.devices.update_one(
        {"device_id": device_id},
        {"$set": {"status": "DISCONNECTED"}}
    )
    
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await manager.broadcast({
        "type": "DEVICE_DISCONNECTED",
        "data": {"device_id": device_id}
    })
    
    return {"message": "Device disconnected", "device_id": device_id}


@router.post("/seed")
async def seed_demo_data():
    """Seed the database with demo data"""
    # Clear existing data
    await db.devices.delete_many({})
    await db.threats.delete_many({})
    await db.alerts.delete_many({})
    await db.risk_history.delete_many({})
    
    # Create demo devices
    demo_devices = [
        {"vendor": "SanDisk", "product": "Ultra 3.0", "device_type": "USB 3.0", "capacity": "32GB", "trust_level": "TRUSTED", "average_risk": 15, "total_threats": 1},
        {"vendor": "Samsung", "product": "T7 Portable", "device_type": "USB-C", "capacity": "500GB", "trust_level": "UNKNOWN", "average_risk": 45, "total_threats": 3},
        {"vendor": "Unknown", "product": "Generic USB", "device_type": "USB", "capacity": "8GB", "trust_level": "SUSPICIOUS", "average_risk": 78, "total_threats": 7},
        {"vendor": "Kingston", "product": "DataTraveler", "device_type": "USB 3.0", "capacity": "64GB", "trust_level": "TRUSTED", "average_risk": 10, "total_threats": 0},
        {"vendor": "Apple", "product": "iPhone 15", "device_type": "MTP", "capacity": "256GB", "trust_level": "TRUSTED", "average_risk": 5, "total_threats": 0},
    ]
    
    created_devices = []
    for d in demo_devices:
        device = DeviceBase(
            vendor=d["vendor"],
            product=d["product"],
            serial=''.join(random.choices('0123456789ABCDEF', k=16)),
            device_type=d["device_type"],
            capacity=d["capacity"],
            trust_level=d["trust_level"],
            average_risk=d["average_risk"],
            total_threats=d["total_threats"],
            status="ACTIVE"
        )
        device_dict = device.model_dump()
        await db.devices.insert_one(device_dict)
        created_devices.append(device_dict)
    
    # Create demo threats
    from models.threat import ThreatBase
    
    demo_threats = [
        {"device_id": created_devices[2]["device_id"], "threat_type": "MALWARE", "threat_name": "Trojan.PDF.Exe", "risk_score": 85, "severity": "CRITICAL", "file_name": "invoice.pdf.exe"},
        {"device_id": created_devices[1]["device_id"], "threat_type": "EXFILTRATION", "threat_name": "Data Transfer Anomaly", "risk_score": 65, "severity": "HIGH", "file_name": "confidential.zip"},
        {"device_id": created_devices[2]["device_id"], "threat_type": "SUSPICIOUS", "threat_name": "Hidden Executable", "risk_score": 55, "severity": "HIGH", "file_name": ".system_update.exe"},
        {"device_id": created_devices[0]["device_id"], "threat_type": "POLICY", "threat_name": "Bulk File Copy", "risk_score": 35, "severity": "MEDIUM", "file_name": "batch_copy.bat"},
        {"device_id": created_devices[2]["device_id"], "threat_type": "MALWARE", "threat_name": "Worm.Autorun", "risk_score": 90, "severity": "CRITICAL", "file_name": "autorun.inf"},
    ]
    
    created_threats = []
    for t in demo_threats:
        threat = ThreatBase(
            device_id=t["device_id"],
            threat_type=t["threat_type"],
            threat_name=t["threat_name"],
            risk_score=t["risk_score"],
            severity=t["severity"],
            file_name=t.get("file_name"),
            file_path=f"/Volumes/USB/{t.get('file_name', '')}",
            detection_method=random.choice(["SIGNATURE", "HEURISTIC", "BEHAVIORAL", "FILE_TYPE"])
        )
        threat_dict = threat.model_dump()
        await db.threats.insert_one(threat_dict)
        created_threats.append(threat_dict)
        
        # Create corresponding alert
        priority = {"LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}.get(t["severity"], 3)
        alert = AlertBase(
            priority=priority,
            title=f"{t['severity']} Threat Detected",
            message=f"{t['threat_name']} detected",
            threat_id=threat_dict["threat_id"],
            device_id=t["device_id"]
        )
        await db.alerts.insert_one(alert.model_dump())
    
    # Create risk history for trending
    for i in range(168):  # 7 days of hourly data
        from datetime import timedelta
        timestamp = (datetime.now(timezone.utc) - timedelta(hours=168-i)).isoformat()
        risk_score = random.randint(20, 70) + random.randint(-15, 15)
        risk_score = max(0, min(100, risk_score))
        
        entry = RiskHistoryEntry(
            device_id=random.choice(created_devices)["device_id"],
            timestamp=timestamp,
            risk_score=risk_score,
            risk_level=threat_engine.get_severity(risk_score),
            active_threats=random.randint(0, 3)
        )
        await db.risk_history.insert_one(entry.model_dump())
    
    return {
        "message": "Demo data seeded successfully",
        "devices_created": len(created_devices),
        "threats_created": len(created_threats)
    }
