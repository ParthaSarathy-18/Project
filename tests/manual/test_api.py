"""Test API endpoints to verify functionality."""

import time
import httpx
import json

BASE_URL = "http://localhost:8000/api/v1"

async def test_endpoints():
    """Test all API endpoints."""
    async with httpx.AsyncClient() as client:
        print("=" * 60)
        print("Testing CyberAttack Early Warning System API")
        print("=" * 60)

        # Test 1: Health check
        print("\n1. Testing Health Check Endpoint...")
        try:
            response = await client.get(f"{BASE_URL}/health", timeout=5)
            print(f"   Status: {response.status_code}")
            print(f"   Response: {json.dumps(response.json(), indent=2)}")
            assert response.status_code == 200, "Health check failed"
            print("   ✅ Health check passed")
        except Exception as e:
            import traceback
            print(f"   ❌ Health check failed: {e}")
            traceback.print_exc()

        # Test 2: Live Risk Assessment
        print("\n2. Testing Live Risk Assessment Endpoint...")
        try:
            response = await client.get(
                f"{BASE_URL}/live-risk?source_ip=0.0.0.0&include_explanation=false",
                timeout=10
            )
            print(f"   Status: {response.status_code}")
            data = response.json()
            print(f"   Response keys: {list(data.keys())}")
            print(f"   Network risk: {data.get('network', {}).get('risk_score', 'N/A')}")
            print(f"   Log risk: {data.get('logs', {}).get('risk_score', 'N/A')}")
            print(f"   Threat risk: {data.get('threat', {}).get('risk_score', 'N/A')}")
            print(f"   Final risk: {data.get('fusion', {}).get('final_risk', 'N/A')}")
            assert response.status_code == 200, "Live risk endpoint failed"
            print("   ✅ Live risk assessment passed")
        except Exception as e:
            import traceback
            print(f"   ❌ Live risk assessment failed: {e}")
            traceback.print_exc()

        # Test 3: Attack types endpoint
        print("\n3. Testing Attack Types Endpoint...")
        try:
            response = await client.get(f"{BASE_URL}/attack/types", timeout=5)
            print(f"   Status: {response.status_code}")
            data = response.json()
            print(f"   Response: {json.dumps(data, indent=2)}")
            assert response.status_code == 200, "Attack types endpoint failed"
            print("   ✅ Attack types endpoint passed")
        except Exception as e:
            print(f"   ❌ Attack types endpoint failed: {e}")

        # Test 4: Get recent alerts
        print("\n4. Testing Recent Alerts Endpoint...")
        try:
            response = await client.get(f"{BASE_URL}/alerts?limit=5", timeout=5)
            print(f"   Status: {response.status_code}")
            data = response.json()
            print(f"   Number of alerts: {len(data.get('alerts', []))}")
            assert response.status_code == 200, "Alerts endpoint failed"
            print("   ✅ Alerts endpoint passed")
        except Exception as e:
            print(f"   ❌ Alerts endpoint failed: {e}")

        print("\n" + "=" * 60)
        print("API Testing Complete!")
        print("=" * 60)

if __name__ == "__main__":
    import asyncio
    asyncio.run(test_endpoints())
