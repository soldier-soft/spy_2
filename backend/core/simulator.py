"""
Device and Activity Simulator for spyUSB
Simulates device connections, threats, and file activities for demo purposes
"""
from typing import Dict, Any, Optional
import random
import hashlib
from datetime import datetime, timezone

from models.device import DeviceBase
from models.threat import ThreatBase
from models.activity import FileActivity
from .threat_engine import threat_engine
from .file_analyzer import file_analyzer


class DeviceSimulator:
    """Simulates USB device connections, threats, and file activities"""
    
    def __init__(self):
        self.vendors = [
            "SanDisk", "Samsung", "Kingston", "Seagate", "WD", 
            "Toshiba", "Sony", "Lexar", "PNY", "Crucial",
            "Transcend", "ADATA", "Corsair", "Patriot", "HP"
        ]
        self.products = [
            "Ultra", "Pro", "Elite", "Extreme", "Flash Drive", 
            "Portable SSD", "Memory Stick", "DataTraveler",
            "Fit Plus", "Cruzer Blade", "T7 Touch", "Extreme Pro"
        ]
        self.device_types = ["USB", "USB 3.0", "USB 3.1", "USB-C", "MTP", "PTP", "OTG"]
        self.capacities = ["8GB", "16GB", "32GB", "64GB", "128GB", "256GB", "512GB", "1TB", "2TB"]
        
        self.threat_types = [
            {"type": "MALWARE", "name": "Trojan.PDF.Exe", "file": "invoice.pdf.exe"},
            {"type": "MALWARE", "name": "Worm.Autorun", "file": "autorun.inf"},
            {"type": "MALWARE", "name": "Ransomware.Crypt", "file": "decrypt_files.exe"},
            {"type": "MALWARE", "name": "Backdoor.RAT", "file": "system_update.exe"},
            {"type": "EXFILTRATION", "name": "Data Transfer Anomaly", "file": "confidential.zip"},
            {"type": "EXFILTRATION", "name": "Bulk Export Detected", "file": "database_dump.sql"},
            {"type": "SUSPICIOUS", "name": "Hidden Executable", "file": ".hidden_installer.exe"},
            {"type": "SUSPICIOUS", "name": "PowerShell Script", "file": "update.ps1"},
            {"type": "SUSPICIOUS", "name": "Encoded Script", "file": "payload.vbs"},
            {"type": "POLICY", "name": "Unauthorized Device", "file": None},
            {"type": "POLICY", "name": "Blocked File Type", "file": "installer.msi"},
        ]
        
        # Normal files for simulation
        self.normal_files = [
            "document.docx", "report.pdf", "image.jpg", "data.xlsx", "notes.txt",
            "backup.zip", "config.json", "script.py", "readme.md", "video.mp4",
            "presentation.pptx", "database.db", "archive.rar", "photo.png",
            "project_files.zip", "meeting_notes.doc", "budget.csv", "resume.pdf"
        ]
        
        # Suspicious files for simulation
        self.suspicious_files = [
            "autorun.inf", "payload.exe", "keylogger.dll", "trojan.pdf.exe",
            "ransomware.bat", ".hidden_malware.exe", "crypto_miner.js",
            "backdoor.ps1", "stealer.vbs", "exploit.cmd", "dropper.scr"
        ]
        
        self.operations = ["CREATE", "UPDATE", "MODIFY", "COPY", "DELETE", "RENAME", "MOVE"]
        self.paths = ["/Documents/", "/Downloads/", "/Pictures/", "/Videos/", 
                     "/Backup/", "/Work/", "/Projects/", "/Desktop/"]
    
    def generate_device(self) -> dict:
        """Generate a simulated device"""
        vendor = random.choice(self.vendors)
        product = random.choice(self.products)
        serial = ''.join(random.choices('0123456789ABCDEF', k=16))
        device_type = random.choice(self.device_types)
        capacity = random.choice(self.capacities)
        
        device = DeviceBase(
            vendor=vendor,
            product=product,
            serial=serial,
            device_type=device_type,
            capacity=capacity,
        )
        return device.model_dump()
    
    def generate_threat(self, device_id: str) -> dict:
        """Generate a simulated threat"""
        threat_template = random.choice(self.threat_types)
        risk_score = random.randint(25, 100)
        severity = threat_engine.get_severity(risk_score)
        
        # Use file analyzer for detected file type
        file_name = threat_template.get("file")
        file_type = None
        if file_name:
            analysis = file_analyzer.analyze_filename(file_name)
            file_type = analysis.get('expected_type', 'UNKNOWN')
        
        threat = ThreatBase(
            device_id=device_id,
            threat_type=threat_template["type"],
            threat_name=threat_template["name"],
            risk_score=risk_score,
            severity=severity,
            file_name=file_name,
            file_path=f"/Volumes/USB/{file_name}" if file_name else None,
            file_hash=hashlib.md5(str(random.random()).encode()).hexdigest() if file_name else None,
            file_type=file_type,
            detection_method=random.choice(["SIGNATURE", "HEURISTIC", "BEHAVIORAL", "FILE_TYPE"]),
            details={
                "confidence": random.randint(70, 99),
                "matched_patterns": random.randint(1, 5),
                "detection_time_ms": random.randint(50, 500)
            }
        )
        return threat.model_dump()
    
    def generate_file_activity(self, device_id: str, device_name: str = "") -> dict:
        """Generate a simulated file activity with file type analysis"""
        # 20% chance of suspicious file
        if random.random() < 0.2:
            file_name = random.choice(self.suspicious_files)
        else:
            file_name = random.choice(self.normal_files)
        
        operation = random.choice(self.operations)
        file_ext = '.' + file_name.split('.')[-1] if '.' in file_name else ''
        file_path = f"/Volumes/USB{random.choice(self.paths)}{file_name}"
        
        # Analyze the file for risk
        file_analysis = file_analyzer.get_risk_for_file(file_name)
        is_suspicious = file_analysis['is_suspicious'] or file_analysis['risk_score'] > 20
        risk_contribution = file_analysis['risk_score']
        
        # Get detected file type
        file_type_detected = file_analysis.get('expected_type', 'UNKNOWN')
        
        activity = FileActivity(
            device_id=device_id,
            device_name=device_name,
            operation=operation,
            file_name=file_name,
            file_path=file_path,
            file_extension=file_ext,
            file_size=random.randint(1024, 10485760),  # 1KB to 10MB
            file_type_detected=file_type_detected,
            old_path=f"/Volumes/USB/Old/{file_name}" if operation in ["RENAME", "MOVE"] else None,
            is_suspicious=is_suspicious,
            risk_contribution=risk_contribution,
            details={
                "file_type": file_ext.replace('.', '').upper() if file_ext else "UNKNOWN",
                "detected_type": file_type_detected,
                "operation_source": "user" if random.random() > 0.3 else "system",
                "analysis": {
                    "has_double_extension": file_analysis.get('has_double_extension', False),
                    "is_hidden": file_analysis.get('is_hidden', False),
                    "risk_factors": file_analysis.get('risk_factors', [])
                }
            }
        )
        return activity.model_dump()


# Singleton instance
simulator = DeviceSimulator()
