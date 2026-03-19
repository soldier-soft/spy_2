"""
Database index creation for spyUSB collections
"""
from .connection import db
import logging

logger = logging.getLogger(__name__)


async def create_indexes():
    """Create MongoDB indexes for optimal query performance"""
    try:
        # Devices collection
        await db.devices.create_index("device_id", unique=True)
        await db.devices.create_index("serial")
        await db.devices.create_index("status")
        await db.devices.create_index("trust_level")
        
        # Threats collection
        await db.threats.create_index("threat_id", unique=True)
        await db.threats.create_index("device_id")
        await db.threats.create_index("severity")
        await db.threats.create_index("timestamp")
        
        # Alerts collection
        await db.alerts.create_index("alert_id", unique=True)
        await db.alerts.create_index("read")
        await db.alerts.create_index("priority")
        
        # Risk history collection
        await db.risk_history.create_index("timestamp")
        await db.risk_history.create_index("device_id")
        
        # File activities collection
        await db.file_activities.create_index("activity_id", unique=True)
        await db.file_activities.create_index("device_id")
        await db.file_activities.create_index("timestamp")
        await db.file_activities.create_index("is_suspicious")
        
        # Whitelist/Blacklist collection
        await db.whitelist_blacklist.create_index("entry_id", unique=True)
        await db.whitelist_blacklist.create_index("entry_type")
        
        # Audit logs collection
        await db.audit_logs.create_index("timestamp")
        
        logger.info("Database indexes created successfully")
    except Exception as e:
        logger.error(f"Error creating indexes: {e}")
        raise
