"""
Helper utilities for spyUSB
"""
from datetime import datetime, timezone
from database.connection import db
from models.audit import AuditLogEntry


async def create_audit_log(action: str, target_type: str, target_id: str, details: dict = {}):
    """Create an audit log entry"""
    log = AuditLogEntry(
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details
    )
    await db.audit_logs.insert_one(log.model_dump().copy())


def format_file_size(bytes_size: int) -> str:
    """Format file size in human-readable format"""
    if bytes_size == 0:
        return '0 B'
    k = 1024
    sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    i = 0
    while bytes_size >= k and i < len(sizes) - 1:
        bytes_size /= k
        i += 1
    return f"{bytes_size:.1f} {sizes[i]}"


def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent path traversal attacks"""
    # Remove any path separators
    filename = filename.replace('/', '').replace('\\', '').replace('..', '')
    # Remove null bytes
    filename = filename.replace('\x00', '')
    return filename
