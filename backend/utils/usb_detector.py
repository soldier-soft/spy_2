"""
USB Device Detector for Real OS-Level Detection
Supports Windows, Linux, and macOS platforms

This module provides real USB device detection using platform-specific methods:
- Windows: WMI (Windows Management Instrumentation)
- Linux: pyudev/sysfs
- macOS: IOKit via subprocess

Note: For the simulation mode (demo), use the DeviceSimulator instead.
"""
import platform
import subprocess
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import asyncio
import re

logger = logging.getLogger(__name__)


class USBDetector:
    """
    Cross-platform USB device detector
    
    Detects USB devices connected to the system using OS-specific APIs.
    Falls back to simulation mode if real detection is not available.
    """
    
    def __init__(self):
        self.platform = platform.system().lower()
        self._is_available = False
        self._check_availability()
    
    def _check_availability(self):
        """Check if USB detection is available on this platform"""
        try:
            if self.platform == 'windows':
                import wmi
                self._is_available = True
            elif self.platform == 'linux':
                # Check for pyudev or sysfs availability
                try:
                    import pyudev
                    self._is_available = True
                except ImportError:
                    # Fall back to sysfs
                    import os
                    if os.path.exists('/sys/bus/usb/devices'):
                        self._is_available = True
            elif self.platform == 'darwin':  # macOS
                # Check if system_profiler is available
                result = subprocess.run(['which', 'system_profiler'], 
                                       capture_output=True, text=True)
                self._is_available = result.returncode == 0
        except Exception as e:
            logger.warning(f"USB detection not available: {e}")
            self._is_available = False
    
    @property
    def is_available(self) -> bool:
        """Check if real USB detection is available"""
        return self._is_available
    
    async def get_connected_devices(self) -> List[Dict[str, Any]]:
        """
        Get list of connected USB devices
        
        Returns:
            List of device dictionaries with vendor, product, serial, etc.
        """
        if not self._is_available:
            logger.info("USB detection not available, using simulation mode")
            return []
        
        try:
            if self.platform == 'windows':
                return await self._detect_windows()
            elif self.platform == 'linux':
                return await self._detect_linux()
            elif self.platform == 'darwin':
                return await self._detect_macos()
        except Exception as e:
            logger.error(f"USB detection failed: {e}")
            return []
        
        return []
    
    async def _detect_windows(self) -> List[Dict[str, Any]]:
        """Detect USB devices on Windows using WMI"""
        devices = []
        
        try:
            import wmi
            c = wmi.WMI()
            
            # Query USB devices
            for drive in c.Win32_DiskDrive():
                if 'USB' in drive.InterfaceType or 'Removable' in str(drive.MediaType):
                    # Try to find mount point
                    mount_point = None
                    try:
                        for partition in drive.associators("Win32_DiskDriveToDiskPartition"):
                            for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                                mount_point = logical_disk.DeviceID + "\\"
                                break
                            if mount_point:
                                break
                    except Exception:
                        pass
                        
                    device = {
                        'vendor': drive.Manufacturer or 'Unknown',
                        'product': drive.Model or 'USB Device',
                        'serial': drive.SerialNumber or 'N/A',
                        'device_type': 'USB',
                        'capacity': self._format_capacity(drive.Size),
                        'device_id': drive.DeviceID,
                        'interface': drive.InterfaceType,
                        'mount_point': mount_point,
                        'detected_at': datetime.now(timezone.utc).isoformat(),
                        'platform': 'windows'
                    }
                    devices.append(device)
            
            # Also check USB controllers for more devices
            for usb in c.Win32_USBControllerDevice():
                dependent = usb.Dependent
                if dependent:
                    try:
                        # Extract device info
                        device_id = dependent.split('"')[1] if '"' in dependent else dependent
                        devices.append({
                            'vendor': 'USB Device',
                            'product': device_id[:20],
                            'serial': 'N/A',
                            'device_type': 'USB',
                            'capacity': 'Unknown',
                            'device_id': device_id[:12].upper(),
                            'detected_at': datetime.now(timezone.utc).isoformat(),
                            'platform': 'windows'
                        })
                    except:
                        pass
                        
        except ImportError:
            logger.error("WMI module not available on Windows")
        except Exception as e:
            logger.error(f"Windows USB detection error: {e}")
        
        return devices
    
    async def _detect_linux(self) -> List[Dict[str, Any]]:
        """Detect USB devices on Linux using pyudev or sysfs"""
        devices = []
        
        try:
            import pyudev
            context = pyudev.Context()
            
            for device in context.list_devices(subsystem='usb', DEVTYPE='usb_device'):
                vendor = device.get('ID_VENDOR', 'Unknown')
                product = device.get('ID_MODEL', 'USB Device')
                serial = device.get('ID_SERIAL_SHORT', 'N/A')
                
                devices.append({
                    'vendor': vendor.replace('_', ' '),
                    'product': product.replace('_', ' '),
                    'serial': serial,
                    'device_type': 'USB',
                    'capacity': 'Unknown',
                    'device_id': device.sys_name[:12].upper(),
                    'bus_id': device.get('BUSNUM', 'N/A'),
                    'dev_id': device.get('DEVNUM', 'N/A'),
                    'detected_at': datetime.now(timezone.utc).isoformat(),
                    'platform': 'linux'
                })
                
        except ImportError:
            # Fall back to sysfs
            logger.info("pyudev not available, using sysfs")
            devices = await self._detect_linux_sysfs()
        except Exception as e:
            logger.error(f"Linux USB detection error: {e}")
        
        return devices
    
    async def _detect_linux_sysfs(self) -> List[Dict[str, Any]]:
        """Detect USB devices on Linux using sysfs directly"""
        import os
        devices = []
        
        usb_path = '/sys/bus/usb/devices'
        if not os.path.exists(usb_path):
            return devices
        
        for device_name in os.listdir(usb_path):
            device_path = os.path.join(usb_path, device_name)
            
            # Skip hubs and interfaces
            if ':' in device_name or not os.path.isdir(device_path):
                continue
            
            try:
                vendor = self._read_sysfs(device_path, 'manufacturer', 'Unknown')
                product = self._read_sysfs(device_path, 'product', 'USB Device')
                serial = self._read_sysfs(device_path, 'serial', 'N/A')
                
                if vendor != 'Unknown' or product != 'USB Device':
                    devices.append({
                        'vendor': vendor,
                        'product': product,
                        'serial': serial,
                        'device_type': 'USB',
                        'capacity': 'Unknown',
                        'device_id': device_name[:12].upper().replace('-', ''),
                        'detected_at': datetime.now(timezone.utc).isoformat(),
                        'platform': 'linux'
                    })
            except Exception:
                continue
        
        return devices
    
    def _read_sysfs(self, path: str, attr: str, default: str) -> str:
        """Read a sysfs attribute"""
        import os
        attr_path = os.path.join(path, attr)
        try:
            if os.path.exists(attr_path):
                with open(attr_path, 'r') as f:
                    return f.read().strip()
        except:
            pass
        return default
    
    async def _detect_macos(self) -> List[Dict[str, Any]]:
        """Detect USB devices on macOS using system_profiler"""
        devices = []
        
        try:
            # Run system_profiler to get USB info
            result = await asyncio.create_subprocess_exec(
                'system_profiler', 'SPUSBDataType', '-json',
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await result.communicate()
            
            if result.returncode == 0:
                import json
                data = json.loads(stdout.decode('utf-8'))
                
                # Parse the USB data
                usb_items = data.get('SPUSBDataType', [])
                for controller in usb_items:
                    devices.extend(self._parse_macos_usb_item(controller))
                    
        except Exception as e:
            logger.error(f"macOS USB detection error: {e}")
        
        return devices
    
    def _parse_macos_usb_item(self, item: dict, depth: int = 0) -> List[Dict[str, Any]]:
        """Recursively parse macOS USB items"""
        devices = []
        
        # Skip internal hubs
        name = item.get('_name', '')
        if 'Hub' in name or 'Controller' in name:
            # Check for child devices
            for child in item.get('_items', []):
                devices.extend(self._parse_macos_usb_item(child, depth + 1))
            return devices
        
        # This looks like an actual device
        if item.get('vendor_id') or item.get('product_id'):
            device = {
                'vendor': item.get('manufacturer', 'Unknown'),
                'product': item.get('_name', 'USB Device'),
                'serial': item.get('serial_num', 'N/A'),
                'device_type': 'USB',
                'capacity': 'Unknown',
                'device_id': (item.get('serial_num', str(hash(name)))[:12]).upper(),
                'vendor_id': item.get('vendor_id', 'N/A'),
                'product_id': item.get('product_id', 'N/A'),
                'detected_at': datetime.now(timezone.utc).isoformat(),
                'platform': 'darwin'
            }
            devices.append(device)
        
        # Check for child devices
        for child in item.get('_items', []):
            devices.extend(self._parse_macos_usb_item(child, depth + 1))
        
        return devices
    
    def _format_capacity(self, size) -> str:
        """Format storage capacity"""
        if not size:
            return 'Unknown'
        try:
            size_int = int(size)
            if size_int >= 1e12:
                return f"{size_int / 1e12:.1f}TB"
            elif size_int >= 1e9:
                return f"{size_int / 1e9:.1f}GB"
            elif size_int >= 1e6:
                return f"{size_int / 1e6:.1f}MB"
            return f"{size_int}B"
        except:
            return 'Unknown'


# Factory function to get the USB detector
_detector_instance: Optional[USBDetector] = None


def get_usb_detector() -> USBDetector:
    """Get the singleton USB detector instance"""
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = USBDetector()
    return _detector_instance
