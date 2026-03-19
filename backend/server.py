"""
spyUSB - Advanced USB Threat Prevention System
Main FastAPI Application

This is the entry point for the spyUSB backend.
The application is now modularly organized:
- database/: MongoDB connection and indexes
- models/: Pydantic data models
- core/: Business logic (threat detection, file analysis, simulation)
- api/: REST API endpoints
- utils/: Helper utilities
"""
from fastapi import FastAPI, APIRouter
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from pathlib import Path
import os
import logging
import sys
from contextlib import asynccontextmanager

# Add backend directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

# Load environment variables
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Import database and create indexes
from database.connection import db, client
from database.indexes import create_indexes

# Import API routers
from api.devices import router as devices_router
from api.threats import router as threats_router
from api.alerts import router as alerts_router
from api.analytics import router as analytics_router
from api.settings import router as settings_router
from api.lists import router as lists_router
from api.activities import router as activities_router
from api.simulation import router as simulation_router
from api.websocket import router as websocket_router

# Import USB detector for real device detection
from utils.usb_detector import get_usb_detector

import asyncio
from api.devices import create_device
from models.device import DeviceCreate
from core.websocket_manager import manager
from utils.helpers import create_audit_log
from utils.file_monitor import file_monitor

async def usb_monitor_task():
    usb_detector = get_usb_detector()
    if not usb_detector.is_available:
        return
        
    known_devices = {}
    
    while True:
        try:
            current_devices = await usb_detector.get_connected_devices()
            current_device_ids = {d.get('serial') or d.get('device_id'): d for d in current_devices}
            
            # Check for new devices
            for dev_id, device_data in current_device_ids.items():
                if dev_id not in known_devices:
                    logger.info(f"New USB device detected: {device_data.get('product')}")
                    create_data = DeviceCreate(
                        vendor=device_data.get('vendor', 'Unknown'),
                        product=device_data.get('product', 'USB Device'),
                        serial=device_data.get('serial'),
                        device_type=device_data.get('device_type', 'USB'),
                        capacity=device_data.get('capacity', 'Unknown')
                    )
                    try:
                        registered_device = await create_device(create_data)
                        if device_data.get('mount_point') and registered_device and 'device_id' in registered_device:
                            file_monitor.start_monitoring(
                                device_id=registered_device['device_id'],
                                device_name=create_data.product,
                                mount_point=device_data.get('mount_point')
                            )
                    except Exception as e:
                        logger.error(f"Error registering new device: {e}")
                    
                    known_devices[dev_id] = device_data
            
            # Check for disconnected devices
            disconnected = [vid for vid in known_devices if vid not in current_device_ids]
            for dev_id in disconnected:
                logger.info(f"USB device disconnected: {known_devices[dev_id].get('product')}")
                # Fetch device from DB by serial or device_id
                serial = known_devices[dev_id].get('serial')
                db_device = await db.devices.find_one({"serial": serial}) if serial else None
                if not db_device:
                    db_device = await db.devices.find_one({"device_id": known_devices[dev_id].get('device_id')})
                
                if db_device:
                    try:
                        await db.devices.update_one(
                            {"device_id": db_device["device_id"]},
                            {"$set": {"status": "DISCONNECTED"}}
                        )
                        await manager.broadcast({
                            "type": "DEVICE_DISCONNECTED",
                            "data": {"device_id": db_device["device_id"]}
                        })
                        await create_audit_log("DEVICE_DISCONNECTED", "DEVICE", db_device["device_id"])
                        file_monitor.stop_monitoring(db_device["device_id"])
                    except Exception as e:
                        logger.error(f"Error handling disconnected device: {e}")
                        
                del known_devices[dev_id]
                
        except Exception as e:
            logger.error(f"USB monitor error: {e}")
            
        await asyncio.sleep(2)

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown - create indexes and initialize components"""
    logger.info("spyUSB Backend Starting...")
    logger.info("=" * 50)
    
    # Create database indexes
    await create_indexes()
    
    # Check USB detection availability
    usb_detector = get_usb_detector()
    logger.info(f"Platform: {usb_detector.platform}")
    logger.info(f"Real USB Detection Available: {usb_detector.is_available}")
    
    # Start background task
    monitor_task = asyncio.create_task(usb_monitor_task())
    
    logger.info("=" * 50)
    logger.info("spyUSB Backend Ready!")
    
    yield
    
    monitor_task.cancel()
    file_monitor.stop_all()
    logger.info("spyUSB Backend Shutting down...")
    client.close()
    logger.info("Database connection closed")

# Create the main app
app = FastAPI(
    title="spyUSB - USB Threat Prevention System",
    description="Advanced USB threat detection and prevention with real-time monitoring",
    version="2.0.0",
    lifespan=lifespan
)

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")


# ============== ROOT ENDPOINTS ==============

@api_router.get("/")
async def root():
    """API root endpoint"""
    usb_detector = get_usb_detector()
    return {
        "message": "spyUSB API - USB Threat Prevention System",
        "version": "2.0.0",
        "features": [
            "Real-time device detection",
            "File type analysis (magic numbers)",
            "Threat detection with risk scoring",
            "Whitelist/Blacklist management",
            "Real-time WebSocket updates"
        ],
        "usb_detection_available": usb_detector.is_available,
        "platform": usb_detector.platform
    }


@api_router.get("/health")
async def health_check():
    """Health check endpoint"""
    from datetime import datetime, timezone
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": "connected"
    }


@api_router.get("/usb/detect")
async def detect_usb_devices():
    """
    Detect real USB devices connected to the system.
    Falls back to empty list if real detection is not available.
    """
    usb_detector = get_usb_detector()
    
    if not usb_detector.is_available:
        return {
            "devices": [],
            "message": "Real USB detection not available on this platform. Use simulation endpoints.",
            "platform": usb_detector.platform,
            "is_simulation": True
        }
    
    devices = await usb_detector.get_connected_devices()
    return {
        "devices": devices,
        "count": len(devices),
        "platform": usb_detector.platform,
        "is_simulation": False
    }


@api_router.get("/file/analyze")
async def analyze_file_type(filename: str, content_hex: str = None):
    """
    Analyze a file for potential threats using file type analysis.
    
    Args:
        filename: The name of the file to analyze
        content_hex: Optional hex-encoded file content (first 100 bytes) for deeper analysis
    """
    from core.file_analyzer import file_analyzer
    from core.threat_engine import threat_engine
    
    # Convert hex content to bytes if provided
    content = None
    if content_hex:
        try:
            content = bytes.fromhex(content_hex)
        except ValueError:
            pass
    
    # Get comprehensive analysis
    if content:
        analysis = file_analyzer.check_extension_mismatch(filename, content)
    else:
        analysis = file_analyzer.get_risk_for_file(filename)
    
    # Also get threat engine analysis
    threat_analysis = threat_engine.analyze_file(filename, content=content)
    
    return {
        "filename": filename,
        "file_type_analysis": analysis,
        "threat_analysis": threat_analysis,
        "is_dangerous": analysis.get('is_dangerous_mismatch', False) or threat_analysis.get('is_threat', False),
        "risk_score": max(analysis.get('risk_score', 0), threat_analysis.get('risk_score', 0)),
        "recommendations": _get_recommendations(analysis, threat_analysis)
    }


def _get_recommendations(file_analysis: dict, threat_analysis: dict) -> list:
    """Generate recommendations based on analysis results"""
    recommendations = []
    
    if file_analysis.get('has_mismatch'):
        recommendations.append({
            "severity": "HIGH",
            "action": "QUARANTINE",
            "message": "File type does not match extension - potential disguised malware"
        })
    
    if file_analysis.get('has_double_extension'):
        recommendations.append({
            "severity": "HIGH", 
            "action": "BLOCK",
            "message": "Double extension detected - common malware technique"
        })
    
    if threat_analysis.get('is_threat'):
        recommendations.append({
            "severity": "CRITICAL",
            "action": "QUARANTINE",
            "message": f"File flagged as threat (score: {threat_analysis.get('risk_score')})"
        })
    
    if file_analysis.get('is_dangerous_extension'):
        recommendations.append({
            "severity": "MEDIUM",
            "action": "SCAN",
            "message": "Executable file type - scan before allowing"
        })
    
    if not recommendations:
        recommendations.append({
            "severity": "LOW",
            "action": "ALLOW",
            "message": "No significant threats detected"
        })
    
    return recommendations


# Include all routers
api_router.include_router(devices_router)
api_router.include_router(threats_router)
api_router.include_router(alerts_router)
api_router.include_router(analytics_router)
api_router.include_router(settings_router)
api_router.include_router(lists_router)
api_router.include_router(activities_router)
api_router.include_router(simulation_router)
api_router.include_router(websocket_router)

# Include the main router in app
app.include_router(api_router)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True)
