#!/usr/bin/env python3

import requests
import sys
import json
import time
from datetime import datetime
from typing import Dict, List, Optional

class SpyUSBAPITester:
    def __init__(self, base_url="https://device-risk-analyzer.preview.emergentagent.com"):
        self.base_url = base_url
        self.api_base = f"{base_url}/api"
        self.tests_run = 0
        self.tests_passed = 0
        self.test_results = []
        
    def run_test(self, name: str, method: str, endpoint: str, expected_status: int = 200, 
                 data: Optional[Dict] = None, params: Optional[Dict] = None) -> tuple[bool, Dict]:
        """Run a single API test"""
        url = f"{self.api_base}{endpoint}"
        headers = {'Content-Type': 'application/json'}
        
        self.tests_run += 1
        print(f"\n🔍 Testing {name}...")
        
        try:
            if method == 'GET':
                response = requests.get(url, headers=headers, params=params)
            elif method == 'POST':
                response = requests.post(url, json=data, headers=headers, params=params)
            elif method == 'PUT':
                response = requests.put(url, json=data, headers=headers)
            elif method == 'PATCH':
                response = requests.patch(url, json=data, headers=headers)
            elif method == 'DELETE':
                response = requests.delete(url, headers=headers)
            
            success = response.status_code == expected_status
            
            try:
                response_data = response.json()
            except:
                response_data = {"text": response.text}
            
            if success:
                self.tests_passed += 1
                print(f"✅ Passed - Status: {response.status_code}")
                if 'message' in response_data:
                    print(f"   Message: {response_data['message']}")
            else:
                print(f"❌ Failed - Expected {expected_status}, got {response.status_code}")
                print(f"   Response: {response.text[:200]}")
            
            self.test_results.append({
                "name": name,
                "method": method,
                "endpoint": endpoint,
                "expected_status": expected_status,
                "actual_status": response.status_code,
                "success": success,
                "response": response_data
            })
            
            return success, response_data
            
        except Exception as e:
            print(f"❌ Failed - Error: {str(e)}")
            self.test_results.append({
                "name": name,
                "method": method,
                "endpoint": endpoint,
                "expected_status": expected_status,
                "actual_status": -1,
                "success": False,
                "error": str(e)
            })
            return False, {}

    def test_health_endpoints(self):
        """Test basic health and info endpoints"""
        print("\n" + "="*50)
        print("🏥 TESTING HEALTH ENDPOINTS")
        print("="*50)
        
        self.run_test("API Root", "GET", "/")
        self.run_test("Health Check", "GET", "/health")
        
    def test_device_endpoints(self):
        """Test device management endpoints"""
        print("\n" + "="*50)
        print("💾 TESTING DEVICE ENDPOINTS")
        print("="*50)
        
        # Get devices
        success, devices_data = self.run_test("Get All Devices", "GET", "/devices")
        
        # Test device filters
        self.run_test("Get Active Devices", "GET", "/devices", params={"status": "ACTIVE"})
        self.run_test("Get Trusted Devices", "GET", "/devices", params={"trust_level": "TRUSTED"})
        
        # Create device
        device_data = {
            "vendor": "TestVendor",
            "product": "TestDevice",
            "serial": f"TEST{int(time.time())}",
            "device_type": "USB",
            "capacity": "32GB"
        }
        
        success, created_device = self.run_test(
            "Create Device", "POST", "/devices", 201, device_data
        )
        
        if success and 'device_id' in created_device:
            device_id = created_device['device_id']
            
            # Get specific device
            self.run_test(f"Get Device by ID", "GET", f"/devices/{device_id}")
            
            # Update device
            update_data = {"trust_level": "TRUSTED", "notes": "Test device"}
            self.run_test(f"Update Device", "PATCH", f"/devices/{device_id}", 200, update_data)
            
            # Test device actions
            self.run_test(f"Approve Device", "POST", f"/devices/{device_id}/approve")
            self.run_test(f"Block Device", "POST", f"/devices/{device_id}/block")
            self.run_test(f"Monitor Device", "POST", f"/devices/{device_id}/monitor")
            
            # Store device_id for later use
            self.test_device_id = device_id
        
    def test_threat_endpoints(self):
        """Test threat management endpoints"""
        print("\n" + "="*50)
        print("⚠️  TESTING THREAT ENDPOINTS")
        print("="*50)
        
        # Get threats
        self.run_test("Get All Threats", "GET", "/threats")
        self.run_test("Get Recent Threats", "GET", "/threats/recent")
        self.run_test("Get Threat Stats", "GET", "/threats/stats")
        
        # Test threat filters
        self.run_test("Get Critical Threats", "GET", "/threats", params={"severity": "CRITICAL"})
        self.run_test("Get Malware Threats", "GET", "/threats", params={"threat_type": "MALWARE"})
        self.run_test("Get Unacknowledged", "GET", "/threats", params={"acknowledged": "false"})
        
    def test_alert_endpoints(self):
        """Test alert management endpoints"""
        print("\n" + "="*50)
        print("🔔 TESTING ALERT ENDPOINTS")
        print("="*50)
        
        # Get alerts
        self.run_test("Get All Alerts", "GET", "/alerts")
        self.run_test("Get Unread Alerts", "GET", "/alerts/unread")
        
        # Test alert filters
        self.run_test("Get Priority Alerts", "GET", "/alerts", params={"priority": 5})
        
    def test_analytics_endpoints(self):
        """Test analytics and dashboard endpoints"""
        print("\n" + "="*50)
        print("📊 TESTING ANALYTICS ENDPOINTS")
        print("="*50)
        
        # Dashboard and analytics
        self.run_test("Get Dashboard Summary", "GET", "/analytics/dashboard")
        self.run_test("Get Risk Trend", "GET", "/analytics/risk-trend")
        self.run_test("Get Threat Types", "GET", "/analytics/threat-types")
        self.run_test("Get Top Devices", "GET", "/analytics/top-devices")
        self.run_test("Get Timeline", "GET", "/analytics/timeline")
        
        # Export functionality
        self.run_test("Export CSV", "GET", "/analytics/export", params={"format": "csv"})
        self.run_test("Export JSON", "GET", "/analytics/export", params={"format": "json"})
        
    def test_settings_endpoints(self):
        """Test settings management endpoints"""
        print("\n" + "="*50)
        print("⚙️  TESTING SETTINGS ENDPOINTS")
        print("="*50)
        
        # Get settings
        success, settings_data = self.run_test("Get Settings", "GET", "/settings")
        self.run_test("Get Risk Weights", "GET", "/settings/risk-weights")
        
        # Update settings
        new_settings = {
            "auto_scan": True,
            "real_time_monitoring": True,
            "auto_block_critical": False,
            "store_history_days": 30
        }
        self.run_test("Update Settings", "PUT", "/settings", 200, new_settings)
        
        # Update risk weights
        new_weights = {
            "unknown_device": 35,
            "suspicious_vendor": 30,
            "malware_hash_match": 70
        }
        self.run_test("Update Risk Weights", "PUT", "/settings/risk-weights", 200, new_weights)
        
    def test_list_endpoints(self):
        """Test whitelist/blacklist endpoints"""
        print("\n" + "="*50)
        print("📝 TESTING WHITELIST/BLACKLIST ENDPOINTS")
        print("="*50)
        
        # Get lists
        self.run_test("Get Whitelist", "GET", "/whitelist")
        self.run_test("Get Blacklist", "GET", "/blacklist")
        
        # Add to whitelist
        success, whitelist_entry = self.run_test(
            "Add to Whitelist", "POST", "/whitelist", 200, None,
            {"target_type": "DEVICE", "value": "TEST_DEVICE_123", "reason": "Test entry"}
        )
        
        # Add to blacklist
        success, blacklist_entry = self.run_test(
            "Add to Blacklist", "POST", "/blacklist", 200, None,
            {"target_type": "FILE_HASH", "value": "abc123def456", "reason": "Test malicious file"}
        )
        
    def test_audit_endpoints(self):
        """Test audit log endpoints"""
        print("\n" + "="*50)
        print("📋 TESTING AUDIT ENDPOINTS")
        print("="*50)
        
        self.run_test("Get Audit Logs", "GET", "/audit-logs")
        self.run_test("Get Limited Audit Logs", "GET", "/audit-logs", params={"limit": 10})
        
    def test_simulation_endpoints(self):
        """Test simulation endpoints"""
        print("\n" + "="*50)
        print("🎮 TESTING SIMULATION ENDPOINTS")
        print("="*50)
        
        # Simulate device connection
        success, sim_device = self.run_test("Simulate Device Connection", "POST", "/simulation/device")
        
        if success and 'device' in sim_device:
            device_id = sim_device['device']['device_id']
            
            # Simulate threat
            self.run_test("Simulate Threat", "POST", "/simulation/threat")
            self.run_test("Simulate Threat on Device", "POST", "/simulation/threat", 
                         params={"device_id": device_id})
            
            # Simulate disconnect
            self.run_test("Simulate Device Disconnect", "POST", f"/simulation/disconnect/{device_id}")
        
        # Seed demo data
        self.run_test("Seed Demo Data", "POST", "/simulation/seed")
        
    def test_error_handling(self):
        """Test error handling and edge cases"""
        print("\n" + "="*50)
        print("🚫 TESTING ERROR HANDLING")
        print("="*50)
        
        # Test 404 errors
        self.run_test("Get Nonexistent Device", "GET", "/devices/INVALID_ID", 404)
        self.run_test("Get Nonexistent Threat", "GET", "/threats/INVALID_ID", 404)
        
        # Test invalid operations
        self.run_test("Approve Nonexistent Device", "POST", "/devices/INVALID_ID/approve", 404)
        self.run_test("Block Nonexistent Device", "POST", "/devices/INVALID_ID/block", 404)
    
    def test_activity_endpoints(self):
        """Test file activity endpoints"""
        print("\n" + "="*50)
        print("📁 TESTING ACTIVITY ENDPOINTS")
        print("="*50)
        
        # Get activities
        success, activities_data = self.run_test("Get All Activities", "GET", "/activities")
        if success and activities_data:
            activities = activities_data.get('activities', [])
            total = activities_data.get('total', 0)
            print(f"   Found {len(activities)} activities, total: {total}")
        
        # Get activity stats
        success, stats_data = self.run_test("Get Activity Stats", "GET", "/activities/stats")
        if success and stats_data:
            print(f"   Stats: Total={stats_data.get('total', 0)}, Suspicious={stats_data.get('suspicious', 0)}")
            print(f"   Recent Hour={stats_data.get('recent_hour', 0)}, Operations={len(stats_data.get('by_operation', {}))}")
        
        # Get recent activities
        success, recent_data = self.run_test("Get Recent Activities", "GET", "/activities/recent")
        if success and recent_data:
            recent_activities = recent_data.get('activities', [])
            print(f"   Found {len(recent_activities)} recent activities")
        
        # Test filtering
        self.run_test("Filter Activities by Operation", "GET", "/activities", 
                     params={"operation": "CREATE", "limit": 10})
        self.run_test("Filter Suspicious Activities", "GET", "/activities", 
                     params={"suspicious_only": "true", "limit": 10})
        
        # Test device-specific activity testing (CRITICAL for Device Details integration)
        print("\n   🎯 Testing Device-Specific Activity Generation...")
        
        # First ensure we have an active device
        success, devices_data = self.run_test("Get Active Devices for Activity Test", "GET", "/devices", 
                                             params={"status": "ACTIVE", "limit": 1})
        device_id = None
        if success and devices_data.get('devices'):
            device_id = devices_data['devices'][0]['device_id']
            print(f"   Using existing device: {device_id}")
        
        # If no devices, create one for testing
        if not device_id:
            device_data = {
                "vendor": "TestVendor",
                "product": "TestDevice",
                "serial": f"ACT_TEST_{int(time.time())}",
                "device_type": "USB",
                "capacity": "32GB"
            }
            success, created_device = self.run_test("Create Device for Activity Test", "POST", "/devices", 201, device_data)
            if success and 'device_id' in created_device:
                device_id = created_device['device_id']
                print(f"   Created test device: {device_id}")
        
        if device_id:
            # Test device-specific activity simulation with device_id parameter
            success, sim_data = self.run_test(
                "Simulate Activity for Specific Device", 
                "POST", 
                "/simulation/activity", 
                200, 
                None, 
                {"device_id": device_id}
            )
            if success and sim_data:
                activity = sim_data.get('activity', {})
                activity_device_id = activity.get('device_id')
                print(f"   Simulated: {activity.get('operation', 'N/A')} - {activity.get('file_name', 'N/A')}")
                print(f"   Activity device_id: {activity_device_id}")
                
                # CRITICAL CHECK: Verify the activity was created for the correct device
                if activity_device_id == device_id:
                    print("   ✅ Activity correctly assigned to specified device")
                    self.tests_run += 1
                    self.tests_passed += 1
                else:
                    print(f"   ❌ Activity assigned to wrong device! Expected: {device_id}, Got: {activity_device_id}")
                    self.tests_run += 1
            
            # Test getting activities for specific device
            success, device_activities = self.run_test(
                f"Get Activities for Device {device_id}", 
                "GET", 
                f"/activities/device/{device_id}"
            )
            if success and device_activities:
                activities = device_activities.get('activities', [])
                print(f"   Device has {len(activities)} activities")
            
            # Test clearing activities for specific device
            self.run_test(f"Clear Activities for Device {device_id}", "DELETE", "/activities/clear", 
                         params={"device_id": device_id})
        
        # Test simulation endpoints  
        success, sim_data = self.run_test("Simulate Single Activity", "POST", "/simulation/activity")
        if success and sim_data:
            activity = sim_data.get('activity', {})
            print(f"   Simulated: {activity.get('operation', 'N/A')} - {activity.get('file_name', 'N/A')}")
        
        # Test bulk simulation
        success, bulk_data = self.run_test("Simulate Bulk Activities", "POST", "/simulation/bulk-activity", 
                                          params={"count": 3})
        if success and bulk_data:
            activities = bulk_data.get('activities', [])
            print(f"   Bulk simulated: {len(activities)} activities")
        
        # Clear activities (test admin function)
        self.run_test("Clear All Activities", "DELETE", "/activities/clear")
        
    def test_websocket_functionality(self):
        """Test WebSocket FILE_ACTIVITY events - basic connectivity only"""
        print("\n" + "="*50) 
        print("🔌 TESTING WEBSOCKET CONNECTIVITY")
        print("="*50)
        
        try:
            import websocket
            import threading
            import json
            
            messages_received = []
            connection_success = False
            
            def on_message(ws, message):
                try:
                    data = json.loads(message)
                    messages_received.append(data)
                    print(f"   📡 WebSocket Message: {data.get('type', 'UNKNOWN')}")
                    if data.get('type') == 'CONNECTION_ESTABLISHED':
                        nonlocal connection_success
                        connection_success = True
                except Exception as e:
                    print(f"   ❌ WebSocket parse error: {e}")
            
            def on_error(ws, error):
                print(f"   ❌ WebSocket Error: {error}")
            
            def on_open(ws):
                print("   ✅ WebSocket connection opened")
            
            # Test WebSocket URL
            ws_url = self.base_url.replace('https://', 'wss://').replace('http://', 'ws://') + '/api/ws'
            print(f"   Connecting to: {ws_url}")
            
            ws = websocket.WebSocketApp(
                ws_url,
                on_message=on_message,
                on_error=on_error,
                on_open=on_open
            )
            
            # Run WebSocket in background
            wst = threading.Thread(target=ws.run_forever)
            wst.daemon = True
            wst.start()
            
            # Wait for connection
            time.sleep(3)
            
            if connection_success:
                print("   ✅ WebSocket connectivity test passed")
                self.tests_run += 1
                self.tests_passed += 1
                
                # Test FILE_ACTIVITY broadcast by simulating an activity
                print("   🚀 Testing FILE_ACTIVITY broadcast...")
                sim_response = requests.post(f"{self.api_base}/simulation/activity", timeout=10)
                time.sleep(2)
                
                file_activity_msgs = [msg for msg in messages_received if msg.get('type') == 'FILE_ACTIVITY']
                if file_activity_msgs:
                    print(f"   ✅ FILE_ACTIVITY broadcast working - received {len(file_activity_msgs)} messages")
                    self.tests_run += 1
                    self.tests_passed += 1
                else:
                    print("   ❌ No FILE_ACTIVITY messages received")
                    self.tests_run += 1
            else:
                print("   ❌ WebSocket connection failed")
                self.tests_run += 1
            
            ws.close()
            
        except ImportError:
            print("   ⚠️  websocket-client not available, skipping WebSocket tests")
        except Exception as e:
            print(f"   ❌ WebSocket test error: {str(e)}")
            self.tests_run += 1
        
    def run_comprehensive_test(self):
        """Run all test suites"""
        print("🚀 Starting Comprehensive spyUSB API Testing")
        print(f"Testing against: {self.api_base}")
        print(f"Started at: {datetime.now()}")
        
        try:
            self.test_health_endpoints()
            self.test_device_endpoints()
            self.test_threat_endpoints()
            self.test_alert_endpoints()
            self.test_analytics_endpoints()
            self.test_settings_endpoints()
            self.test_list_endpoints()
            self.test_audit_endpoints()
            self.test_activity_endpoints()  # NEW: Activity page testing
            self.test_websocket_functionality()  # NEW: WebSocket testing
            self.test_simulation_endpoints()
            self.test_error_handling()
            
        except Exception as e:
            print(f"\n💥 Test suite error: {str(e)}")
        
        # Print final results
        print("\n" + "="*60)
        print("📊 FINAL TEST RESULTS")
        print("="*60)
        print(f"Total Tests Run: {self.tests_run}")
        print(f"Tests Passed: {self.tests_passed}")
        print(f"Tests Failed: {self.tests_run - self.tests_passed}")
        print(f"Success Rate: {(self.tests_passed/self.tests_run)*100:.1f}%")
        
        # Print failed tests
        failed_tests = [t for t in self.test_results if not t['success']]
        if failed_tests:
            print(f"\n❌ Failed Tests ({len(failed_tests)}):")
            for test in failed_tests:
                error_msg = test.get('error', f'Status {test.get("actual_status", "unknown")}')
                print(f"  • {test['name']}: {error_msg}")
        else:
            print("\n✅ All tests passed!")
        
        print(f"\nCompleted at: {datetime.now()}")
        
        return self.tests_passed == self.tests_run

def main():
    """Main test function"""
    tester = SpyUSBAPITester()
    
    success = tester.run_comprehensive_test()
    
    # Save detailed results to file
    results_file = f"/tmp/spyusb_test_results_{int(time.time())}.json"
    try:
        with open(results_file, 'w') as f:
            json.dump({
                "summary": {
                    "total_tests": tester.tests_run,
                    "passed_tests": tester.tests_passed,
                    "failed_tests": tester.tests_run - tester.tests_passed,
                    "success_rate": (tester.tests_passed/tester.tests_run)*100 if tester.tests_run > 0 else 0,
                    "timestamp": datetime.now().isoformat()
                },
                "test_results": tester.test_results
            }, f, indent=2)
        print(f"\n📄 Detailed results saved to: {results_file}")
    except Exception as e:
        print(f"\n⚠️  Could not save results file: {e}")
    
    return 0 if success else 1

if __name__ == "__main__":
    sys.exit(main())