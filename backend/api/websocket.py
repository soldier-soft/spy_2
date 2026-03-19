"""
WebSocket API endpoint for spyUSB real-time updates
"""
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
import asyncio
import logging

from core.websocket_manager import manager
from api.devices import approve_device, block_device, monitor_device
from api.alerts import acknowledge_alert
from database.connection import db

logger = logging.getLogger(__name__)

router = APIRouter(tags=["websocket"])


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time updates"""
    await manager.connect(websocket)
    try:
        # Send initial connection confirmation
        await websocket.send_json({
            "type": "CONNECTION_ESTABLISHED",
            "data": {"message": "Connected to spyUSB real-time feed"}
        })
        
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_json(), timeout=30.0)
                
                # Handle client messages
                if data.get("type") == "PING":
                    await websocket.send_json({"type": "PONG", "data": {}})
                
                elif data.get("type") == "GET_DEVICES":
                    devices = await db.devices.find({"status": "ACTIVE"}, {"_id": 0}).to_list(50)
                    await websocket.send_json({
                        "type": "DEVICES_LIST",
                        "data": {"devices": devices}
                    })
                
                elif data.get("type") == "DEVICE_ACTION":
                    action = data.get("data", {}).get("action")
                    device_id = data.get("data", {}).get("device_id")
                    if action == "BLOCK":
                        await block_device(device_id)
                    elif action == "APPROVE":
                        await approve_device(device_id)
                    elif action == "MONITOR":
                        await monitor_device(device_id)
                
                elif data.get("type") == "ALERT_ACK":
                    alert_id = data.get("data", {}).get("alert_id")
                    if alert_id:
                        await acknowledge_alert(alert_id)
                
            except asyncio.TimeoutError:
                # Send heartbeat
                await websocket.send_json({"type": "HEARTBEAT", "data": {}})
                
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        manager.disconnect(websocket)
