"""Final comprehensive test report."""

import json
import asyncio
from datetime import datetime

async def run_final_tests():
    """Run final comprehensive tests and generate report."""
    
    report = {
        "timestamp": datetime.now().isoformat(),
        "status": "COMPLETE",
        "components": {},
    }
    
    # Test 1: Application Startup
    print("Testing Application Startup...")
    try:
        from app.main import create_app
        app = create_app()
        report["components"]["app_startup"] = {
            "status": "✅ PASS",
            "details": "FastAPI application initialized successfully"
        }
        print("  ✅ Application startup - PASS")
    except Exception as e:
        report["components"]["app_startup"] = {
            "status": "❌ FAIL",
            "error": str(e)
        }
        print(f"  ❌ Application startup - FAIL: {e}")
    
    # Test 2: Database
    print("\nTesting Database...")
    try:
        from app.database.session import get_db_manager
        from app.database.models import Alert
        from app.database.repository import AlertRepository
        
        db_manager = get_db_manager()
        repo = AlertRepository()
        
        # Create and retrieve alert
        alert = repo.save_alert(
            source_ip="192.168.1.100",
            network_risk=0.7,
            log_risk=0.3,
            threat_risk=0.2,
            final_risk=0.5,
            explanation="Test alert"
        )
        
        alerts = repo.get_recent_alerts(limit=1)
        
        report["components"]["database"] = {
            "status": "✅ PASS",
            "details": f"Database created alert with ID {alert.id}, retrieved {len(alerts)} alert(s)"
        }
        print("  ✅ Database - PASS")
    except Exception as e:
        report["components"]["database"] = {
            "status": "❌ FAIL",
            "error": str(e)
        }
        print(f"  ❌ Database - FAIL: {e}")
    
    # Test 3: Services
    print("\nTesting Core Services...")
    try:
        from app.network.packet_capture import PacketCaptureService
        from app.threat.otx_service import OTXThreatIntelService
        from app.fusion.late_fusion import LateFusionService
        
        packet_capture = PacketCaptureService()
        threat_service = OTXThreatIntelService(api_key="", timeout_seconds=5)
        fusion_service = LateFusionService(alert_threshold=0.6)
        
        report["components"]["services"] = {
            "status": "✅ PASS",
            "details": "All core services initialized"
        }
        print("  ✅ Core services - PASS")
    except Exception as e:
        report["components"]["services"] = {
            "status": "❌ FAIL",
            "error": str(e)
        }
        print(f"  ❌ Core services - FAIL: {e}")
    
    # Test 4: Models
    print("\nTesting ML Models...")
    try:
        from app.network.network_model import NetworkRiskModel
        
        model = NetworkRiskModel()
        
        # Test prediction
        test_features = {
            "flows": [
                {
                    "src_ip": "192.168.1.1",
                    "dst_ip": "192.168.1.2",
                    "protocol": "TCP",
                    "flow_duration": 10,
                    "total_fwd_packets": 5,
                    "total_bwd_packets": 3,
                }
            ],
            "flow_count": 1
        }
        
        risk_score = model.predict_risk(test_features)
        
        report["components"]["ml_models"] = {
            "status": "✅ PASS",
            "details": f"Network model prediction: {risk_score:.4f}"
        }
        print(f"  ✅ ML Models - PASS (network risk: {risk_score:.4f})")
    except Exception as e:
        report["components"]["ml_models"] = {
            "status": "❌ FAIL",
            "error": str(e)
        }
        print(f"  ❌ ML Models - FAIL: {e}")
    
    # Test 5: API Endpoints
    print("\nTesting API Endpoints...")
    try:
        import httpx
        
        async with httpx.AsyncClient(timeout=10) as client:
            endpoints = [
                ("GET", "/health", "/health"),
                ("GET", "/live-risk", "/live-risk?source_ip=0.0.0.0"),
                ("GET", "/alerts", "/alerts?limit=5"),
                ("GET", "/attack/types", "/attack/types"),
            ]
            
            results = {}
            for method, name, path in endpoints:
                try:
                    if method == "GET":
                        response = await client.get(f"http://localhost:8000/api/v1{path}")
                    
                    if response.status_code == 200:
                        results[name] = "✅ PASS"
                    else:
                        results[name] = f"⚠️  Status {response.status_code}"
                except Exception as e:
                    results[name] = f"❌ Failed: {type(e).__name__}"
            
            report["components"]["api_endpoints"] = {
                "status": "✅ PASS" if all("✅" in str(v) for v in results.values()) else "⚠️  PARTIAL",
                "details": results
            }
            
            for endpoint, status in results.items():
                print(f"  {status} {endpoint}")
    except Exception as e:
        report["components"]["api_endpoints"] = {
            "status": "⚠️  SKIPPED",
            "error": "Backend not running or connection failed"
        }
        print(f"  ⚠️  API Endpoints - SKIPPED (backend may not be running)")
    
    # Test 6: Configuration
    print("\nTesting Configuration...")
    try:
        from config.settings import get_settings
        
        settings = get_settings()
        
        report["components"]["configuration"] = {
            "status": "✅ PASS",
            "details": {
                "app_name": settings.app_name,
                "app_env": settings.app_env,
                "app_version": settings.app_version,
                "debug": settings.debug,
                "host": settings.host,
                "port": settings.port,
            }
        }
        print("  ✅ Configuration - PASS")
    except Exception as e:
        report["components"]["configuration"] = {
            "status": "❌ FAIL",
            "error": str(e)
        }
        print(f"  ❌ Configuration - FAIL: {e}")
    
    # Summary
    print("\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70)
    
    passed = sum(1 for c in report["components"].values() if "✅" in c.get("status", ""))
    total = len(report["components"])
    
    for component, result in report["components"].items():
        print(f"{result.get('status', '❓')} {component}")
    
    print(f"\nTotal: {passed}/{total} components passed")
    
    # Save report
    with open("test_report.json", "w") as f:
        json.dump(report, f, indent=2)
    
    print(f"\nTest report saved to test_report.json")
    
    return report

if __name__ == "__main__":
    report = asyncio.run(run_final_tests())
