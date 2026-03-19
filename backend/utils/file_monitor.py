import os
import asyncio
import logging
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from models.activity import FileActivity
from core.websocket_manager import manager
from database.connection import db

logger = logging.getLogger(__name__)

class USBFileEventHandler(FileSystemEventHandler):
    def __init__(self, device_id: str, device_name: str, loop: asyncio.AbstractEventLoop):
        self.device_id = device_id
        self.device_name = device_name
        self.loop = loop

    def on_any_event(self, event):
        if event.is_directory:
            return
            
        operation = "MODIFY"
        if event.event_type == 'created':
            operation = "CREATE"
        elif event.event_type == 'deleted':
            operation = "DELETE"
        elif event.event_type == 'moved':
            operation = "MOVE"
            
        file_path = event.src_path
        file_name = os.path.basename(file_path)
        file_extension = os.path.splitext(file_name)[1]
        
        try:
            file_size = os.path.getsize(file_path) if os.path.exists(file_path) else 0
        except:
            file_size = 0
            
        activity = FileActivity(
            device_id=self.device_id,
            device_name=self.device_name,
            operation=operation,
            file_name=file_name,
            file_path=file_path,
            file_extension=file_extension,
            file_size=file_size
        )
        
        if event.event_type == 'moved':
            activity.old_path = event.src_path
            activity.file_path = event.dest_path
            activity.file_name = os.path.basename(event.dest_path)
            
        # Avoid creating too many noise events (e.g. system volume info)
        if "System Volume Information" in file_path:
            return
            
        activity_dict = activity.model_dump()
        
        # Schedule the async db save and broadcast
        asyncio.run_coroutine_threadsafe(self._save_and_broadcast(activity_dict), self.loop)
        
    async def _save_and_broadcast(self, activity_dict):
        try:
            await db.activities.insert_one(activity_dict.copy())
            await manager.broadcast({
                "type": "FILE_ACTIVITY",
                "data": activity_dict,
                "device_id": self.device_id
            })
        except Exception as e:
            logger.error(f"Error saving/broadcasting file task: {e}")

class USBFileMonitor:
    def __init__(self):
        self.observer = Observer()
        self.watches = {}
        try:
            self.observer.start()
        except:
            pass
        
    def start_monitoring(self, device_id: str, device_name: str, mount_point: str):
        if device_id in self.watches:
            return
        if not mount_point or not os.path.exists(mount_point):
            return
            
        logger.info(f"Starting real-time file monitoring on {mount_point} for {device_name}")
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.get_event_loop()
            
        handler = USBFileEventHandler(device_id, device_name, loop)
        try:
            watch = self.observer.schedule(handler, mount_point, recursive=True)
            self.watches[device_id] = watch
        except Exception as e:
            logger.error(f"Failed to start monitoring {mount_point}: {e}")
            
    def stop_monitoring(self, device_id: str):
        if device_id in self.watches:
            logger.info(f"Stopping real-time file monitoring for {device_id}")
            try:
                self.observer.unschedule(self.watches[device_id])
            except Exception as e:
                pass
            del self.watches[device_id]
            
    def stop_all(self):
        for dev_id in list(self.watches.keys()):
            self.stop_monitoring(dev_id)
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join()

file_monitor = USBFileMonitor()
