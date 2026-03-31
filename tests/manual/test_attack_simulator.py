"""Test script to validate all attack types work correctly."""

import time
import json
from app.attack.attack_service import get_attack_simulator

def print_header(title):
    """Print a formatted header."""
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}\n")

def test_all_attacks():
    """Test all attack types with safe parameters."""
    
    simulator = get_attack_simulator()
    target_ip = "127.0.0.1"
    test_duration = 5  # Use short duration for testing
    
    attacks_to_test = [
        ("port_scan", "Port Enumeration"),
        ("syn_flood", "TCP SYN Flooding"),
        ("udp_flood", "UDP Packet Flooding"),
        ("http_flood", "HTTP Request Flooding"),
        ("slowloris", "Slowloris Resource Exhaustion"),
        ("ddos", "DDoS Connection Flooding"),
        ("brute_force", "Brute Force Attack"),
        ("dns_flood", "DNS Query Flooding"),
    ]
    
    print_header("ATTACK SIMULATOR VALIDATION TEST")
    print(f"Testing against: {target_ip}")
    print(f"Attack duration: {test_duration} seconds")
    print(f"Total attacks to test: {len(attacks_to_test)}\n")
    
    results = []
    
    for attack_id, attack_name in attacks_to_test:
        try:
            print(f"Testing: {attack_name} ({attack_id})")
            print("-" * 50)
            
            # Start attack
            result = simulator.start_attack(
                attack_type=attack_id,
                target_ip=target_ip,
                duration=test_duration
            )
            
            # Check response
            if "error" in result:
                print(f"  ❌ FAILED: {result['message']}")
                results.append({
                    "attack": attack_id,
                    "status": "FAILED",
                    "message": result.get('message', 'Unknown error')
                })
            else:
                print(f"  ✅ STARTED")
                print(f"     Type: {result['status']}")
                print(f"     Target: {result['target']}")
                print(f"     Duration: {result.get('duration', 'N/A')}s")
                print(f"     Description: {result['description']}")
                results.append({
                    "attack": attack_id,
                    "status": "STARTED",
                    "message": "Attack initiated successfully"
                })
            
            print()
            
        except Exception as e:
            print(f"  ❌ ERROR: {str(e)}")
            results.append({
                "attack": attack_id,
                "status": "ERROR",
                "message": str(e)
            })
            print()
    
    # Summary
    print_header("TEST SUMMARY")
    
    passed = sum(1 for r in results if r["status"] != "ERROR")
    failed = sum(1 for r in results if r["status"] == "ERROR")
    started = sum(1 for r in results if r["status"] == "STARTED")
    
    print(f"Total Tests: {len(results)}")
    print(f"✅ Started: {started}")
    print(f"❌ Failed: {failed}")
    print(f"⚠️  Errors: {sum(1 for r in results if r['status'] == 'ERROR')}")
    
    print("\nDetailed Results:")
    print("-" * 60)
    for result in results:
        status_icon = "✅" if result["status"] == "STARTED" else "❌"
        print(f"{status_icon} {result['attack']:<15} {result['status']:<10} {result['message']}")
    
    # Test IP validation
    print_header("IP VALIDATION TEST")
    
    valid_ips = ["127.0.0.1", "192.168.1.1", "10.0.0.1", "172.16.0.1"]
    invalid_ips = ["8.8.8.8", "1.1.1.1", "192.168.1.256"]
    
    print("Testing valid IPs:")
    for ip in valid_ips:
        is_safe = simulator.is_safe_target(ip)
        icon = "✅" if is_safe else "❌"
        print(f"  {icon} {ip}: {'SAFE' if is_safe else 'UNSAFE'}")
    
    print("\nTesting invalid IPs (should be UNSAFE):")
    for ip in invalid_ips:
        is_safe = simulator.is_safe_target(ip)
        icon = "✅" if not is_safe else "❌"
        print(f"  {icon} {ip}: {'SAFE (ERROR!)' if is_safe else 'UNSAFE (correct)'}")
    
    # API endpoint test
    print_header("API ENDPOINT INFORMATION")
    print("Attack API Endpoints:")
    print("  POST /api/v1/attack/start")
    print("    - Start an attack simulation")
    print("    - Parameters: attack_type, target_ip, duration")
    print("\n  GET /api/v1/attack/types")
    print("    - List all available attack types")
    print("\nExample API Call:")
    print("""
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \\
  -H "Content-Type: application/json" \\
  -d '{
    "attack_type": "syn_flood",
    "target_ip": "127.0.0.1",
    "duration": 30
  }'
    """)
    
    print_header("✅ VALIDATION TEST COMPLETE")
    return len([r for r in results if r["status"] == "STARTED"]) == len(attacks_to_test)

if __name__ == "__main__":
    success = test_all_attacks()
    exit(0 if success else 1)
