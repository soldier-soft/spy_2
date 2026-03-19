"""
spyUSB API Tests - Comprehensive testing for USB Threat Prevention System
Tests cover: Devices, Threats, File Analysis, Simulation, Whitelist/Blacklist
"""
import pytest
import requests
import os
import uuid
from datetime import datetime

# Get base URL from environment
BASE_URL = os.environ.get('REACT_APP_BACKEND_URL', '').rstrip('/')
if not BASE_URL:
    pytest.skip("REACT_APP_BACKEND_URL not set", allow_module_level=True)

API_BASE = f"{BASE_URL}/api"


class TestHealthAndRoot:
    """Health and root endpoint tests"""
    
    def test_health_check(self):
        """Test API health endpoint"""
        response = requests.get(f"{API_BASE}/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data
        assert data["database"] == "connected"
        print("✓ Health check passed")
    
    def test_root_endpoint(self):
        """Test API root endpoint"""
        response = requests.get(f"{API_BASE}/")
        assert response.status_code == 200
        data = response.json()
        assert "version" in data
        assert "features" in data
        assert "Real-time device detection" in data["features"]
        print("✓ Root endpoint passed")


class TestSimulationAndSeeding:
    """Simulation and data seeding tests"""
    
    def test_seed_demo_data(self):
        """Test seeding demo data - creates 5 devices and 5 threats"""
        response = requests.post(f"{API_BASE}/simulation/seed")
        assert response.status_code == 200
        data = response.json()
        assert data["devices_created"] == 5
        assert data["threats_created"] == 5
        assert "message" in data
        print(f"✓ Seeded {data['devices_created']} devices, {data['threats_created']} threats")
    
    def test_simulate_device_connection(self):
        """Test simulating a new device connection"""
        response = requests.post(f"{API_BASE}/simulation/device")
        assert response.status_code == 200
        data = response.json()
        assert "device" in data
        assert "device_id" in data["device"]
        assert "vendor" in data["device"]
        print(f"✓ Simulated device: {data['device']['vendor']} {data['device']['product']}")
    
    def test_simulate_threat(self):
        """Test simulating a threat detection"""
        response = requests.post(f"{API_BASE}/simulation/threat")
        assert response.status_code == 200
        data = response.json()
        assert "threat" in data
        assert "threat_id" in data["threat"]
        assert "severity" in data["threat"]
        assert "alert" in data
        print(f"✓ Simulated threat: {data['threat']['threat_name']} - {data['threat']['severity']}")
    
    def test_simulate_file_activity(self):
        """Test simulating file activity on a device"""
        # First get a device
        devices_response = requests.get(f"{API_BASE}/devices", params={"status": "ACTIVE", "limit": 1})
        if devices_response.status_code == 200 and devices_response.json().get("devices"):
            device_id = devices_response.json()["devices"][0]["device_id"]
            response = requests.post(f"{API_BASE}/simulation/activity", params={"device_id": device_id})
            assert response.status_code == 200
            data = response.json()
            assert "activity" in data
            assert data["activity"]["device_id"] == device_id
            print(f"✓ Simulated activity: {data['activity']['operation']} - {data['activity']['file_name']}")
        else:
            pytest.skip("No active devices for activity simulation")


class TestDevicesAPI:
    """Device management API tests"""
    
    @pytest.fixture(autouse=True)
    def setup(self):
        """Ensure we have seeded data"""
        requests.post(f"{API_BASE}/simulation/seed")
    
    def test_get_all_devices(self):
        """Test getting all devices"""
        response = requests.get(f"{API_BASE}/devices")
        assert response.status_code == 200
        data = response.json()
        assert "devices" in data
        assert "total" in data
        assert data["total"] >= 5  # We seeded 5 devices
        print(f"✓ Got {data['total']} devices")
    
    def test_get_devices_filtered_by_status(self):
        """Test filtering devices by status"""
        response = requests.get(f"{API_BASE}/devices", params={"status": "ACTIVE"})
        assert response.status_code == 200
        data = response.json()
        assert "devices" in data
        for device in data["devices"]:
            assert device["status"] == "ACTIVE"
        print(f"✓ Filtered ACTIVE devices: {len(data['devices'])}")
    
    def test_get_devices_filtered_by_trust_level(self):
        """Test filtering devices by trust level"""
        response = requests.get(f"{API_BASE}/devices", params={"trust_level": "TRUSTED"})
        assert response.status_code == 200
        data = response.json()
        for device in data["devices"]:
            assert device["trust_level"] == "TRUSTED"
        print(f"✓ Filtered TRUSTED devices: {len(data['devices'])}")
    
    def test_get_device_by_id(self):
        """Test getting a specific device"""
        # Get first device
        devices_response = requests.get(f"{API_BASE}/devices", params={"limit": 1})
        devices = devices_response.json()["devices"]
        if devices:
            device_id = devices[0]["device_id"]
            response = requests.get(f"{API_BASE}/devices/{device_id}")
            assert response.status_code == 200
            data = response.json()
            assert data["device_id"] == device_id
            print(f"✓ Got device: {data['vendor']} {data['product']}")
        else:
            pytest.skip("No devices to test")
    
    def test_get_nonexistent_device(self):
        """Test getting a device that doesn't exist"""
        response = requests.get(f"{API_BASE}/devices/nonexistent-device-id-12345")
        assert response.status_code == 404
        print("✓ Correctly returned 404 for nonexistent device")
    
    def test_approve_device(self):
        """Test approving a device - sets trust level to TRUSTED"""
        # Get a device that's not already trusted
        devices_response = requests.get(f"{API_BASE}/devices")
        devices = devices_response.json()["devices"]
        device = next((d for d in devices if d["trust_level"] != "TRUSTED"), None)
        
        if device:
            device_id = device["device_id"]
            response = requests.post(f"{API_BASE}/devices/{device_id}/approve")
            assert response.status_code == 200
            
            # Verify the device is now TRUSTED
            verify_response = requests.get(f"{API_BASE}/devices/{device_id}")
            assert verify_response.json()["trust_level"] == "TRUSTED"
            print(f"✓ Approved device: {device_id} - now TRUSTED")
        else:
            print("✓ All devices already trusted, skipping approve test")
    
    def test_block_device(self):
        """Test blocking a device - sets trust level to BLOCKED"""
        # Get an active device
        devices_response = requests.get(f"{API_BASE}/devices", params={"status": "ACTIVE"})
        devices = devices_response.json()["devices"]
        
        if devices:
            device_id = devices[0]["device_id"]
            response = requests.post(f"{API_BASE}/devices/{device_id}/block")
            assert response.status_code == 200
            
            # Verify device is blocked
            verify_response = requests.get(f"{API_BASE}/devices/{device_id}")
            assert verify_response.json()["trust_level"] == "BLOCKED"
            assert verify_response.json()["status"] == "BLOCKED"
            print(f"✓ Blocked device: {device_id}")
        else:
            pytest.skip("No active devices to block")
    
    def test_monitor_device(self):
        """Test setting device to monitoring mode"""
        # First seed fresh data
        requests.post(f"{API_BASE}/simulation/seed")
        devices_response = requests.get(f"{API_BASE}/devices")
        devices = devices_response.json()["devices"]
        
        if devices:
            device_id = devices[0]["device_id"]
            response = requests.post(f"{API_BASE}/devices/{device_id}/monitor")
            assert response.status_code == 200
            
            # Verify device is in monitoring mode
            verify_response = requests.get(f"{API_BASE}/devices/{device_id}")
            assert verify_response.json()["trust_level"] == "SUSPICIOUS"
            assert verify_response.json()["status"] == "MONITORING"
            print(f"✓ Device set to monitoring: {device_id}")
        else:
            pytest.skip("No devices to monitor")


class TestThreatsAPI:
    """Threat detection API tests"""
    
    @pytest.fixture(autouse=True)
    def setup(self):
        """Ensure we have seeded data"""
        requests.post(f"{API_BASE}/simulation/seed")
    
    def test_get_all_threats(self):
        """Test getting all threats"""
        response = requests.get(f"{API_BASE}/threats")
        assert response.status_code == 200
        data = response.json()
        assert "threats" in data
        assert "total" in data
        assert data["total"] >= 5  # We seeded 5 threats
        print(f"✓ Got {data['total']} threats")
    
    def test_get_recent_threats(self):
        """Test getting recent threats"""
        response = requests.get(f"{API_BASE}/threats/recent", params={"limit": 5})
        assert response.status_code == 200
        data = response.json()
        assert "threats" in data
        assert len(data["threats"]) <= 5
        print(f"✓ Got {len(data['threats'])} recent threats")
    
    def test_get_threat_stats(self):
        """Test getting threat statistics"""
        response = requests.get(f"{API_BASE}/threats/stats")
        assert response.status_code == 200
        data = response.json()
        assert "total" in data
        assert "by_severity" in data
        assert "unacknowledged" in data
        print(f"✓ Threat stats: {data['total']} total, {data['unacknowledged']} unacknowledged")
    
    def test_threats_have_severity_badges(self):
        """Verify threats have proper severity levels"""
        response = requests.get(f"{API_BASE}/threats")
        data = response.json()
        
        valid_severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for threat in data["threats"]:
            assert threat["severity"] in valid_severities
            assert "risk_score" in threat
            assert 0 <= threat["risk_score"] <= 100
        print(f"✓ All threats have valid severity badges")


class TestFileAnalysisAPI:
    """File type analysis API tests - Magic number detection"""
    
    def test_analyze_safe_pdf(self):
        """Test analyzing a normal PDF filename"""
        response = requests.get(f"{API_BASE}/file/analyze", params={"filename": "report.pdf"})
        assert response.status_code == 200
        data = response.json()
        assert data["filename"] == "report.pdf"
        assert "file_type_analysis" in data
        assert "threat_analysis" in data
        assert "is_dangerous" in data
        assert "risk_score" in data
        print(f"✓ Analyzed report.pdf - risk score: {data['risk_score']}")
    
    def test_analyze_double_extension_attack(self):
        """Test detecting double extension attack (e.g., invoice.pdf.exe)"""
        response = requests.get(f"{API_BASE}/file/analyze", params={"filename": "invoice.pdf.exe"})
        assert response.status_code == 200
        data = response.json()
        
        # Should detect double extension
        assert data["file_type_analysis"]["has_double_extension"] == True
        assert data["risk_score"] > 0
        print(f"✓ Double extension detected - risk score: {data['risk_score']}")
    
    def test_analyze_executable_file(self):
        """Test analyzing an executable file"""
        response = requests.get(f"{API_BASE}/file/analyze", params={"filename": "setup.exe"})
        assert response.status_code == 200
        data = response.json()
        
        assert data["file_type_analysis"]["is_dangerous_extension"] == True
        print(f"✓ Executable detected - dangerous: {data['file_type_analysis']['is_dangerous_extension']}")
    
    def test_analyze_with_magic_bytes_pe_executable(self):
        """Test detecting PE executable disguised as PDF using magic bytes"""
        # 4D5A90000300000004000000 is the start of a PE executable (MZ header)
        content_hex = "4D5A90000300000004000000FFFF0000B80000000000000040000000"
        response = requests.get(f"{API_BASE}/file/analyze", params={
            "filename": "document.pdf",
            "content_hex": content_hex
        })
        assert response.status_code == 200
        data = response.json()
        
        # Should detect mismatch - claims to be PDF but is actually PE executable
        assert data["is_dangerous"] == True
        assert data["file_type_analysis"]["has_mismatch"] == True or data["file_type_analysis"]["is_dangerous_mismatch"] == True
        print(f"✓ PE executable disguised as PDF detected - risk score: {data['risk_score']}")
    
    def test_analyze_hidden_file(self):
        """Test detecting hidden files"""
        response = requests.get(f"{API_BASE}/file/analyze", params={"filename": ".system_config"})
        assert response.status_code == 200
        data = response.json()
        
        assert data["file_type_analysis"]["is_hidden"] == True
        print(f"✓ Hidden file detected")
    
    def test_analyze_autorun_inf(self):
        """Test detecting autorun.inf (common malware vector)"""
        response = requests.get(f"{API_BASE}/file/analyze", params={"filename": "autorun.inf"})
        assert response.status_code == 200
        data = response.json()
        
        assert data["file_type_analysis"]["is_suspicious_name"] == True
        print(f"✓ Autorun.inf detected as suspicious")


class TestWhitelistBlacklistAPI:
    """Whitelist and Blacklist management tests"""
    
    def test_get_whitelist(self):
        """Test getting whitelist entries"""
        response = requests.get(f"{API_BASE}/whitelist")
        assert response.status_code == 200
        data = response.json()
        assert "entries" in data
        print(f"✓ Got {len(data['entries'])} whitelist entries")
    
    def test_add_to_whitelist(self):
        """Test adding an entry to whitelist"""
        test_value = f"TEST_WL_{uuid.uuid4().hex[:8]}"
        response = requests.post(f"{API_BASE}/whitelist", params={
            "target_type": "DEVICE",
            "value": test_value,
            "reason": "Test whitelist entry"
        })
        assert response.status_code == 200
        data = response.json()
        assert "entry" in data
        assert data["entry"]["value"] == test_value
        
        # Verify it appears in whitelist
        verify_response = requests.get(f"{API_BASE}/whitelist")
        entries = verify_response.json()["entries"]
        assert any(e["value"] == test_value for e in entries)
        
        # Cleanup
        entry_id = data["entry"]["entry_id"]
        requests.delete(f"{API_BASE}/whitelist/{entry_id}")
        print(f"✓ Added and verified whitelist entry")
    
    def test_get_blacklist(self):
        """Test getting blacklist entries"""
        response = requests.get(f"{API_BASE}/blacklist")
        assert response.status_code == 200
        data = response.json()
        assert "entries" in data
        print(f"✓ Got {len(data['entries'])} blacklist entries")
    
    def test_add_to_blacklist(self):
        """Test adding an entry to blacklist"""
        test_value = f"TEST_BL_{uuid.uuid4().hex[:8]}"
        response = requests.post(f"{API_BASE}/blacklist", params={
            "target_type": "FILE_HASH",
            "value": test_value,
            "reason": "Test blacklist entry"
        })
        assert response.status_code == 200
        data = response.json()
        assert "entry" in data
        assert data["entry"]["value"] == test_value
        
        # Verify it appears in blacklist
        verify_response = requests.get(f"{API_BASE}/blacklist")
        entries = verify_response.json()["entries"]
        assert any(e["value"] == test_value for e in entries)
        
        # Cleanup
        entry_id = data["entry"]["entry_id"]
        requests.delete(f"{API_BASE}/blacklist/{entry_id}")
        print(f"✓ Added and verified blacklist entry")


class TestAnalyticsAPI:
    """Analytics and reporting API tests"""
    
    @pytest.fixture(autouse=True)
    def setup(self):
        """Ensure we have seeded data"""
        requests.post(f"{API_BASE}/simulation/seed")
    
    def test_get_dashboard_stats(self):
        """Test getting dashboard statistics"""
        response = requests.get(f"{API_BASE}/analytics/dashboard")
        assert response.status_code == 200
        data = response.json()
        assert "active_devices" in data
        assert "active_threats" in data
        assert "total_devices" in data
        assert "total_threats" in data
        assert "average_risk" in data
        print(f"✓ Dashboard: {data['active_devices']} devices, {data['active_threats']} threats")
    
    def test_get_risk_trend(self):
        """Test getting risk trend data"""
        response = requests.get(f"{API_BASE}/analytics/risk-trend", params={"days": 7})
        assert response.status_code == 200
        data = response.json()
        assert "trend" in data
        print(f"✓ Got {len(data['trend'])} risk trend data points")
    
    def test_get_threat_distribution(self):
        """Test getting threat type distribution"""
        response = requests.get(f"{API_BASE}/analytics/threat-types")
        assert response.status_code == 200
        data = response.json()
        assert "distribution" in data
        print(f"✓ Got threat distribution for {len(data['distribution'])} types")
    
    def test_export_csv(self):
        """Test exporting data as CSV"""
        response = requests.get(f"{API_BASE}/analytics/export", params={"format": "csv"})
        assert response.status_code == 200
        assert "text/csv" in response.headers.get("content-type", "") or len(response.content) > 0
        print(f"✓ CSV export successful - {len(response.content)} bytes")


class TestSettingsAPI:
    """Settings management API tests"""
    
    def test_get_settings(self):
        """Test getting all settings"""
        response = requests.get(f"{API_BASE}/settings")
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, dict)
        print(f"✓ Got settings")
    
    def test_update_settings(self):
        """Test updating settings"""
        new_settings = {
            "auto_scan": True,
            "real_time_monitoring": True,
            "store_history_days": 30
        }
        response = requests.put(f"{API_BASE}/settings", json=new_settings)
        assert response.status_code == 200
        print(f"✓ Updated settings")
    
    def test_get_risk_weights(self):
        """Test getting risk weight configuration"""
        response = requests.get(f"{API_BASE}/settings/risk-weights")
        assert response.status_code == 200
        data = response.json()
        assert "weights" in data
        print(f"✓ Got {len(data['weights'])} risk weight settings")


class TestAlertsAPI:
    """Alert management API tests"""
    
    @pytest.fixture(autouse=True)
    def setup(self):
        """Ensure we have seeded data with alerts"""
        requests.post(f"{API_BASE}/simulation/seed")
    
    def test_get_all_alerts(self):
        """Test getting all alerts"""
        response = requests.get(f"{API_BASE}/alerts")
        assert response.status_code == 200
        data = response.json()
        assert "alerts" in data
        print(f"✓ Got {len(data['alerts'])} alerts")
    
    def test_get_unread_alerts(self):
        """Test getting unread alerts"""
        response = requests.get(f"{API_BASE}/alerts/unread", params={"limit": 10})
        assert response.status_code == 200
        data = response.json()
        assert "alerts" in data
        print(f"✓ Got {len(data['alerts'])} unread alerts")


class TestActivityAPI:
    """File activity API tests"""
    
    def test_get_activities(self):
        """Test getting file activities"""
        response = requests.get(f"{API_BASE}/activities")
        assert response.status_code == 200
        data = response.json()
        assert "activities" in data
        print(f"✓ Got {len(data['activities'])} activities")
    
    def test_get_activity_stats(self):
        """Test getting activity statistics"""
        response = requests.get(f"{API_BASE}/activities/stats")
        assert response.status_code == 200
        data = response.json()
        assert "total" in data
        print(f"✓ Activity stats: {data['total']} total")


class TestUSBDetection:
    """USB detection endpoint tests (simulated environment)"""
    
    def test_usb_detect_endpoint(self):
        """Test USB detection endpoint - returns simulation mode in container"""
        response = requests.get(f"{API_BASE}/usb/detect")
        assert response.status_code == 200
        data = response.json()
        assert "devices" in data
        assert "platform" in data
        # In container environment, this will likely return simulation mode
        print(f"✓ USB detection: platform={data['platform']}, is_simulation={data.get('is_simulation', 'N/A')}")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
