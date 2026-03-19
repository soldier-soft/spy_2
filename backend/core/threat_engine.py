"""
Threat Detection Engine for spyUSB
Enhanced with file type analysis capabilities
"""
from typing import Dict, Any, List, Optional
import hashlib
import logging
from .file_analyzer import file_analyzer

logger = logging.getLogger(__name__)


class ThreatDetectionEngine:
    """
    Central threat detection engine that combines multiple detection methods:
    - Signature-based detection (malware hashes)
    - Heuristic detection (suspicious patterns)
    - Behavioral detection (anomalous activity)
    - File type analysis (magic number detection)
    """
    
    def __init__(self):
        # Known malware hashes (MD5, SHA256 samples)
        self.malware_signatures = [
            "e3b0c44298fc1c149afbf4c8996fb924",  # Empty file hash
            "d41d8cd98f00b204e9800998ecf8427e",  # Empty MD5
            "098f6bcd4621d373cade4e832627b4f6",  # "test"
            "5d41402abc4b2a76b9719d911017c592",  # "hello"
            # Add more known malware hashes here
        ]
        
        # Suspicious file extensions
        self.suspicious_extensions = [
            '.exe', '.bat', '.ps1', '.vbs', '.sh', '.cmd', '.scr', 
            '.pif', '.com', '.hta', '.msi', '.dll', '.sys'
        ]
        
        # Double extension attack patterns
        self.double_extensions = [
            '.pdf.exe', '.doc.exe', '.jpg.exe', '.txt.exe', '.doc.scr',
            '.png.exe', '.mp3.exe', '.avi.exe', '.docx.exe', '.xlsx.exe'
        ]
        
        # System files that shouldn't be modified
        self.protected_files = [
            'autorun.inf', 'desktop.ini', 'ntuser.dat', 'boot.ini',
            'config.sys', 'system.ini', 'win.ini'
        ]
        
        # Suspicious keywords in file content
        self.suspicious_keywords = [
            'powershell', 'cmd.exe', 'eval(', 'exec(', 'system(',
            'shell_exec', 'base64_decode', 'fromcharcode', 'wget',
            'curl', 'invoke-expression', 'downloadstring'
        ]
    
    def calculate_file_hash(self, content: str) -> str:
        """Calculate MD5 hash of content"""
        if isinstance(content, str):
            content = content.encode()
        return hashlib.md5(content).hexdigest()
    
    def get_severity(self, score: int) -> str:
        """Get severity level from risk score"""
        if score <= 20:
            return "LOW"
        elif score <= 50:
            return "MEDIUM"
        elif score <= 80:
            return "HIGH"
        return "CRITICAL"
    
    def analyze_file(self, filename: str, filepath: str = "", 
                     content: Optional[bytes] = None) -> Dict[str, Any]:
        """
        Comprehensive file analysis combining all detection methods
        
        Args:
            filename: Name of the file
            filepath: Full path to the file
            content: Optional file content bytes for deep analysis
            
        Returns:
            Complete threat analysis result
        """
        risk_factors = []
        total_risk = 0
        detection_methods = []
        
        # 1. File type analysis (most important for detecting disguised executables)
        file_type_analysis = file_analyzer.get_risk_for_file(filename, content)
        
        if file_type_analysis['risk_score'] > 0:
            total_risk += file_type_analysis['risk_score']
            risk_factors.extend(file_type_analysis['risk_factors'])
            detection_methods.append('FILE_TYPE')
        
        # 2. Extension-based analysis
        ext = '.' + filename.split('.')[-1].lower() if '.' in filename else ''
        
        if ext in self.suspicious_extensions:
            if 'dangerous_extension' not in [f['factor'] for f in risk_factors]:
                risk_factors.append({"factor": "executable_file", "weight": 25})
                total_risk += 25
            detection_methods.append('EXTENSION')
        
        # 3. Double extension check
        for de in self.double_extensions:
            if filename.lower().endswith(de):
                if 'double_extension' not in [f['factor'] for f in risk_factors]:
                    risk_factors.append({"factor": "double_extension", "weight": 30})
                    total_risk += 30
                detection_methods.append('DOUBLE_EXT')
                break
        
        # 4. Protected/system file check
        if filename.lower() in self.protected_files:
            risk_factors.append({"factor": "protected_file_modified", "weight": 40})
            total_risk += 40
            detection_methods.append('PROTECTED_FILE')
        
        # 5. Hidden file check
        if filename.startswith('.') or filename.startswith('~'):
            if 'hidden_file' not in [f['factor'] for f in risk_factors]:
                risk_factors.append({"factor": "hidden_file", "weight": 20})
                total_risk += 20
            detection_methods.append('HIDDEN')
        
        # 6. Content analysis (if available)
        if content:
            # Hash-based detection
            try:
                content_str = content.decode('utf-8', errors='ignore') if isinstance(content, bytes) else content
                file_hash = self.calculate_file_hash(content_str)
                
                if file_hash in self.malware_signatures:
                    risk_factors.append({"factor": "malware_hash_match", "weight": 60})
                    total_risk += 60
                    detection_methods.append('SIGNATURE')
                
                # Keyword detection
                content_lower = content_str.lower()
                for keyword in self.suspicious_keywords:
                    if keyword in content_lower:
                        risk_factors.append({
                            "factor": f"suspicious_keyword_{keyword}",
                            "weight": 15
                        })
                        total_risk += 15
                        if 'KEYWORD' not in detection_methods:
                            detection_methods.append('KEYWORD')
                        break  # Only count once
            except Exception as e:
                logger.warning(f"Content analysis failed: {e}")
        
        # Cap at 100
        total_risk = min(total_risk, 100)
        
        return {
            "risk_score": total_risk,
            "risk_factors": risk_factors,
            "severity": self.get_severity(total_risk),
            "detection_methods": detection_methods,
            "file_type_analysis": file_type_analysis,
            "is_threat": total_risk >= 50
        }
    
    def analyze_device(self, device: dict, is_new: bool = True) -> Dict[str, Any]:
        """
        Analyze device for potential threats
        
        Args:
            device: Device data dictionary
            is_new: Whether this is a newly connected device
            
        Returns:
            Device risk analysis result
        """
        risk_factors = []
        total_risk = 0
        
        if is_new:
            risk_factors.append({"factor": "unknown_device", "weight": 30})
            total_risk += 30
        
        # Check for suspicious vendor
        suspicious_vendors = ["unknown", "generic", "test", "fake", "counterfeit"]
        vendor_lower = device.get("vendor", "").lower()
        if any(sv in vendor_lower for sv in suspicious_vendors):
            risk_factors.append({"factor": "suspicious_vendor", "weight": 25})
            total_risk += 25
        
        # Check threat history
        threat_count = device.get("total_threats", 0)
        if threat_count > 5:
            risk_factors.append({"factor": "known_threat_history", "weight": 45})
            total_risk += 45
        elif threat_count > 2:
            risk_factors.append({"factor": "moderate_threat_history", "weight": 25})
            total_risk += 25
        
        # Check if device was previously blocked
        if device.get("blacklisted", False):
            risk_factors.append({"factor": "blacklisted_device", "weight": 50})
            total_risk += 50
        
        # Check connection frequency (if connecting too often)
        connection_count = device.get("connection_count", 0)
        if connection_count > 50:
            risk_factors.append({"factor": "frequent_connections", "weight": 15})
            total_risk += 15
        
        total_risk = min(total_risk, 100)
        
        return {
            "risk_score": total_risk,
            "risk_factors": risk_factors,
            "severity": self.get_severity(total_risk),
            "should_block": total_risk >= 80,
            "should_monitor": total_risk >= 50
        }
    
    def analyze_activity_pattern(self, activities: List[dict]) -> Dict[str, Any]:
        """
        Analyze a pattern of file activities for suspicious behavior
        
        Args:
            activities: List of recent file activities
            
        Returns:
            Pattern analysis result
        """
        if not activities:
            return {"risk_score": 0, "patterns": [], "severity": "LOW"}
        
        risk_factors = []
        total_risk = 0
        
        # Check for bulk operations (data exfiltration indicator)
        if len(activities) > 10:
            copy_count = sum(1 for a in activities if a.get('operation') == 'COPY')
            if copy_count > 5:
                risk_factors.append({
                    "factor": "bulk_copy_operations",
                    "description": f"{copy_count} copy operations detected",
                    "weight": 30
                })
                total_risk += 30
        
        # Check for multiple executable accesses
        exe_activities = [a for a in activities 
                        if any(a.get('file_name', '').lower().endswith(ext) 
                              for ext in self.suspicious_extensions)]
        if len(exe_activities) > 3:
            risk_factors.append({
                "factor": "multiple_executable_access",
                "description": f"{len(exe_activities)} executable file activities",
                "weight": 35
            })
            total_risk += 35
        
        # Check for suspicious file sequence (copy then delete original)
        operations = [a.get('operation') for a in activities]
        if 'COPY' in operations and 'DELETE' in operations:
            risk_factors.append({
                "factor": "copy_delete_pattern",
                "description": "Potential data theft pattern detected",
                "weight": 25
            })
            total_risk += 25
        
        # Check for system folder access
        system_paths = ['system32', 'windows', 'program files', '/etc', '/usr', '/bin']
        system_access = [a for a in activities 
                        if any(sp in a.get('file_path', '').lower() for sp in system_paths)]
        if system_access:
            risk_factors.append({
                "factor": "system_folder_access",
                "description": f"Access to system folders detected",
                "weight": 20
            })
            total_risk += 20
        
        total_risk = min(total_risk, 100)
        
        return {
            "risk_score": total_risk,
            "risk_factors": risk_factors,
            "severity": self.get_severity(total_risk),
            "activity_count": len(activities),
            "suspicious_activities": len([a for a in activities if a.get('is_suspicious')])
        }


# Singleton instance
threat_engine = ThreatDetectionEngine()
