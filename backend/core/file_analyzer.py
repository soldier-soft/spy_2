"""
File Type Analyzer - Magic Number Detection
Analyzes file headers to detect actual file types regardless of extension
"""
from typing import Dict, Any, Optional, Tuple
import struct
import logging

logger = logging.getLogger(__name__)


class FileTypeAnalyzer:
    """
    Detects file types by analyzing magic numbers (file signatures)
    rather than relying on file extensions.
    """
    
    def __init__(self):
        # File signature database: magic bytes -> (file_type, description, is_dangerous)
        self.signatures: Dict[bytes, Tuple[str, str, bool]] = {
            # Executables - DANGEROUS
            b'\x4D\x5A': ('PE_EXE', 'Windows Executable (PE)', True),
            b'\x7F\x45\x4C\x46': ('ELF', 'Linux Executable (ELF)', True),
            b'\xCA\xFE\xBA\xBE': ('MACHO', 'macOS Executable (Mach-O)', True),
            b'\xCE\xFA\xED\xFE': ('MACHO32', 'macOS 32-bit Executable', True),
            b'\xCF\xFA\xED\xFE': ('MACHO64', 'macOS 64-bit Executable', True),
            b'\xFE\xED\xFA\xCE': ('MACHO_BE', 'macOS Big-Endian Executable', True),
            b'\xFE\xED\xFA\xCF': ('MACHO64_BE', 'macOS 64-bit Big-Endian', True),
            
            # Scripts - POTENTIALLY DANGEROUS
            b'#!/': ('SCRIPT', 'Unix Shell Script', True),
            b'#!': ('SCRIPT', 'Script File', True),
            
            # Archives - Monitor
            b'\x50\x4B\x03\x04': ('ZIP', 'ZIP Archive', False),
            b'\x50\x4B\x05\x06': ('ZIP_EMPTY', 'Empty ZIP Archive', False),
            b'\x50\x4B\x07\x08': ('ZIP_SPAN', 'Spanned ZIP Archive', False),
            b'\x52\x61\x72\x21\x1A\x07\x00': ('RAR', 'RAR Archive', False),
            b'\x52\x61\x72\x21\x1A\x07\x01\x00': ('RAR5', 'RAR5 Archive', False),
            b'\x37\x7A\xBC\xAF\x27\x1C': ('7Z', '7-Zip Archive', False),
            b'\x1F\x8B': ('GZIP', 'GZIP Archive', False),
            b'\x42\x5A\x68': ('BZIP2', 'BZIP2 Archive', False),
            b'\xFD\x37\x7A\x58\x5A\x00': ('XZ', 'XZ Archive', False),
            
            # Documents
            b'\x25\x50\x44\x46': ('PDF', 'PDF Document', False),
            b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1': ('OLE2', 'MS Office Document (OLE2)', False),
            b'\x50\x4B\x03\x04\x14\x00\x06\x00': ('OOXML', 'MS Office Open XML', False),
            
            # Images
            b'\xFF\xD8\xFF': ('JPEG', 'JPEG Image', False),
            b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A': ('PNG', 'PNG Image', False),
            b'\x47\x49\x46\x38': ('GIF', 'GIF Image', False),
            b'\x42\x4D': ('BMP', 'BMP Image', False),
            b'\x00\x00\x01\x00': ('ICO', 'ICO Icon', False),
            b'\x00\x00\x02\x00': ('CUR', 'CUR Cursor', False),
            b'\x49\x49\x2A\x00': ('TIFF_LE', 'TIFF Image (Little Endian)', False),
            b'\x4D\x4D\x00\x2A': ('TIFF_BE', 'TIFF Image (Big Endian)', False),
            b'\x52\x49\x46\x46': ('RIFF', 'RIFF File (WebP/AVI/WAV)', False),
            
            # Media
            b'\x00\x00\x00\x20\x66\x74\x79\x70': ('MP4', 'MP4 Video', False),
            b'\x00\x00\x00\x18\x66\x74\x79\x70': ('MP4', 'MP4 Video', False),
            b'\x00\x00\x00\x1C\x66\x74\x79\x70': ('MP4', 'MP4 Video', False),
            b'\x49\x44\x33': ('MP3', 'MP3 Audio (ID3)', False),
            b'\xFF\xFB': ('MP3', 'MP3 Audio', False),
            b'\xFF\xFA': ('MP3', 'MP3 Audio', False),
            b'\xFF\xF3': ('MP3', 'MP3 Audio', False),
            b'\x4F\x67\x67\x53': ('OGG', 'OGG Media', False),
            b'\x1A\x45\xDF\xA3': ('WEBM', 'WebM/MKV Video', False),
            b'\x66\x4C\x61\x43': ('FLAC', 'FLAC Audio', False),
            
            # Dangerous file content patterns
            b'AUTORUN': ('AUTORUN', 'Autorun Configuration', True),
            b'[AutoRun]': ('AUTORUN', 'Autorun Configuration', True),
            b'powershell': ('PS_SCRIPT', 'PowerShell Content', True),
            b'<script': ('JS_SCRIPT', 'Embedded JavaScript', True),
            b'eval(': ('EVAL_CODE', 'Eval Code Pattern', True),
            
            # Database files
            b'\x53\x51\x4C\x69\x74\x65': ('SQLITE', 'SQLite Database', False),
            
            # Encrypted/Encoded (suspicious)
            b'\x00\x00\x00\x00\x00\x00\x00\x00': ('NULL_PADDING', 'Null-padded file', False),
        }
        
        # Extension to expected type mapping
        self.extension_types: Dict[str, str] = {
            '.exe': 'PE_EXE',
            '.dll': 'PE_EXE',
            '.sys': 'PE_EXE',
            '.bat': 'BATCH',
            '.cmd': 'BATCH',
            '.ps1': 'POWERSHELL',
            '.vbs': 'VBSCRIPT',
            '.js': 'JAVASCRIPT',
            '.sh': 'SCRIPT',
            '.pdf': 'PDF',
            '.doc': 'OLE2',
            '.docx': 'OOXML',
            '.xls': 'OLE2',
            '.xlsx': 'OOXML',
            '.zip': 'ZIP',
            '.rar': 'RAR',
            '.7z': '7Z',
            '.jpg': 'JPEG',
            '.jpeg': 'JPEG',
            '.png': 'PNG',
            '.gif': 'GIF',
            '.mp3': 'MP3',
            '.mp4': 'MP4',
            '.avi': 'RIFF',
        }
        
        # High-risk file types
        self.dangerous_types = {
            'PE_EXE', 'ELF', 'MACHO', 'MACHO32', 'MACHO64', 'MACHO_BE', 'MACHO64_BE',
            'SCRIPT', 'AUTORUN', 'PS_SCRIPT', 'JS_SCRIPT', 'EVAL_CODE',
            'BATCH', 'POWERSHELL', 'VBSCRIPT'
        }
        
        # Extension mismatch dangerous combinations
        self.dangerous_mismatches = [
            # File claims to be document but is executable
            ('.pdf', 'PE_EXE'),
            ('.doc', 'PE_EXE'),
            ('.docx', 'PE_EXE'),
            ('.xls', 'PE_EXE'),
            ('.xlsx', 'PE_EXE'),
            ('.jpg', 'PE_EXE'),
            ('.png', 'PE_EXE'),
            ('.txt', 'PE_EXE'),
            ('.txt', 'SCRIPT'),
            # Hidden executable extensions
            ('.pdf.exe', 'PE_EXE'),
            ('.doc.exe', 'PE_EXE'),
            ('.jpg.exe', 'PE_EXE'),
        ]
    
    def analyze_content(self, content: bytes) -> Dict[str, Any]:
        """
        Analyze file content using magic numbers
        
        Args:
            content: Raw file bytes (at least first 16 bytes needed)
            
        Returns:
            Dict with detected_type, description, is_dangerous, confidence
        """
        if not content or len(content) < 2:
            return {
                'detected_type': 'UNKNOWN',
                'description': 'Unable to analyze - insufficient data',
                'is_dangerous': False,
                'confidence': 0
            }
        
        # Check against all signatures (longest first for accuracy)
        sorted_sigs = sorted(self.signatures.items(), key=lambda x: len(x[0]), reverse=True)
        
        for magic, (file_type, description, is_dangerous) in sorted_sigs:
            if content[:len(magic)] == magic:
                return {
                    'detected_type': file_type,
                    'description': description,
                    'is_dangerous': is_dangerous or file_type in self.dangerous_types,
                    'confidence': 95,
                    'magic_offset': 0,
                    'magic_length': len(magic)
                }
            # Also check with offset for some formats
            if len(content) > len(magic) + 4:
                for offset in [4, 8, 16, 32]:
                    if content[offset:offset+len(magic)] == magic:
                        return {
                            'detected_type': file_type,
                            'description': description,
                            'is_dangerous': is_dangerous or file_type in self.dangerous_types,
                            'confidence': 80,
                            'magic_offset': offset,
                            'magic_length': len(magic)
                        }
        
        # Check for text-based scripts
        try:
            text_start = content[:500].decode('utf-8', errors='ignore').lower()
            if 'powershell' in text_start or 'param(' in text_start:
                return {
                    'detected_type': 'POWERSHELL',
                    'description': 'PowerShell Script',
                    'is_dangerous': True,
                    'confidence': 85
                }
            if '<script' in text_start or 'javascript' in text_start:
                return {
                    'detected_type': 'JAVASCRIPT',
                    'description': 'JavaScript Content',
                    'is_dangerous': True,
                    'confidence': 80
                }
            if '@echo off' in text_start or 'rem ' in text_start:
                return {
                    'detected_type': 'BATCH',
                    'description': 'Windows Batch Script',
                    'is_dangerous': True,
                    'confidence': 85
                }
            if 'autorun' in text_start and ('open=' in text_start or 'shellexecute=' in text_start):
                return {
                    'detected_type': 'AUTORUN',
                    'description': 'Autorun Configuration',
                    'is_dangerous': True,
                    'confidence': 95
                }
        except:
            pass
        
        return {
            'detected_type': 'UNKNOWN',
            'description': 'Unknown file type',
            'is_dangerous': False,
            'confidence': 0
        }
    
    def analyze_filename(self, filename: str) -> Dict[str, Any]:
        """
        Analyze filename for suspicious patterns
        
        Args:
            filename: The filename to analyze
            
        Returns:
            Dict with extension_type, has_double_extension, is_suspicious
        """
        filename_lower = filename.lower()
        
        # Get extension
        ext = ''
        if '.' in filename:
            ext = '.' + filename.split('.')[-1].lower()
        
        # Check for double extension attacks
        double_ext_patterns = ['.pdf.exe', '.doc.exe', '.jpg.exe', '.txt.exe', '.png.exe', 
                              '.doc.scr', '.pdf.scr', '.mp3.exe', '.avi.exe']
        has_double_extension = any(filename_lower.endswith(de) for de in double_ext_patterns)
        
        # Check for hidden files (Unix-style)
        is_hidden = filename.startswith('.') or filename.startswith('~')
        
        # Check for suspicious names
        suspicious_names = ['autorun.inf', 'desktop.ini', 'thumbs.db', 'ntuser.dat',
                          'pagefile.sys', 'hiberfil.sys', 'system.ini', 'win.ini']
        is_suspicious_name = filename_lower in suspicious_names
        
        # Get expected type from extension
        expected_type = self.extension_types.get(ext, 'UNKNOWN')
        
        # Check if it's a known dangerous extension
        dangerous_extensions = ['.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.scr', 
                               '.com', '.pif', '.hta', '.msi', '.js', '.jse', '.wsf', '.wsh']
        is_dangerous_ext = ext in dangerous_extensions
        
        return {
            'extension': ext,
            'expected_type': expected_type,
            'has_double_extension': has_double_extension,
            'is_hidden': is_hidden,
            'is_suspicious_name': is_suspicious_name,
            'is_dangerous_extension': is_dangerous_ext,
            'is_suspicious': has_double_extension or is_suspicious_name or is_dangerous_ext
        }
    
    def check_extension_mismatch(self, filename: str, content: bytes) -> Dict[str, Any]:
        """
        Check if file content matches its extension (detect extension spoofing)
        
        Args:
            filename: The filename
            content: File content bytes
            
        Returns:
            Dict with mismatch info and risk assessment
        """
        filename_analysis = self.analyze_filename(filename)
        content_analysis = self.analyze_content(content)
        
        ext = filename_analysis['extension']
        expected_type = filename_analysis['expected_type']
        actual_type = content_analysis['detected_type']
        
        # Check for mismatch
        has_mismatch = (expected_type != 'UNKNOWN' and 
                       actual_type != 'UNKNOWN' and 
                       expected_type != actual_type)
        
        # Check if this is a dangerous mismatch
        is_dangerous_mismatch = (ext, actual_type) in self.dangerous_mismatches
        
        risk_score = 0
        risk_factors = []
        
        if has_mismatch:
            risk_score += 35
            risk_factors.append({
                'factor': 'extension_mismatch',
                'description': f'File claims to be {expected_type} but is actually {actual_type}',
                'weight': 35
            })
        
        if is_dangerous_mismatch:
            risk_score += 40
            risk_factors.append({
                'factor': 'dangerous_mismatch',
                'description': f'Executable disguised as {ext} file',
                'weight': 40
            })
        
        if filename_analysis['has_double_extension']:
            risk_score += 30
            risk_factors.append({
                'factor': 'double_extension',
                'description': 'File uses double extension attack pattern',
                'weight': 30
            })
        
        if content_analysis['is_dangerous']:
            risk_score += 25
            risk_factors.append({
                'factor': 'dangerous_content',
                'description': f'Content type {actual_type} is inherently dangerous',
                'weight': 25
            })
        
        return {
            'filename': filename,
            'extension': ext,
            'expected_type': expected_type,
            'actual_type': actual_type,
            'actual_description': content_analysis['description'],
            'has_mismatch': has_mismatch,
            'is_dangerous_mismatch': is_dangerous_mismatch,
            'content_is_dangerous': content_analysis['is_dangerous'],
            'risk_score': min(risk_score, 100),
            'risk_factors': risk_factors,
            'detection_confidence': content_analysis['confidence']
        }
    
    def get_risk_for_file(self, filename: str, content: Optional[bytes] = None) -> Dict[str, Any]:
        """
        Get complete risk assessment for a file
        
        Args:
            filename: The filename
            content: Optional file content for deeper analysis
            
        Returns:
            Complete risk assessment dict
        """
        filename_analysis = self.analyze_filename(filename)
        
        if content:
            full_analysis = self.check_extension_mismatch(filename, content)
            return {
                **full_analysis,
                'filename_analysis': filename_analysis,
                'has_content_analysis': True
            }
        
        # Without content, just use filename analysis
        risk_score = 0
        risk_factors = []
        
        if filename_analysis['is_dangerous_extension']:
            risk_score += 25
            risk_factors.append({
                'factor': 'dangerous_extension',
                'weight': 25
            })
        
        if filename_analysis['has_double_extension']:
            risk_score += 30
            risk_factors.append({
                'factor': 'double_extension',
                'weight': 30
            })
        
        if filename_analysis['is_suspicious_name']:
            risk_score += 20
            risk_factors.append({
                'factor': 'suspicious_filename',
                'weight': 20
            })
        
        if filename_analysis['is_hidden']:
            risk_score += 15
            risk_factors.append({
                'factor': 'hidden_file',
                'weight': 15
            })
        
        return {
            'filename': filename,
            **filename_analysis,
            'risk_score': min(risk_score, 100),
            'risk_factors': risk_factors,
            'has_content_analysis': False
        }


# Singleton instance
file_analyzer = FileTypeAnalyzer()
