# Attack Simulation Module - Documentation

## Overview

The Attack Simulation Module enables you to test your CyberAttack Early Warning System by generating real network attacks. This helps validate that your monitoring system correctly detects and alerts on malicious activity.

⚠️ **FOR EDUCATIONAL AND TESTING PURPOSES ONLY**

---

## Safety Features

The attack simulator includes multiple safety restrictions:

1. **IP Address Restrictions**: Only allows attacks against:
   - Localhost (127.0.0.0/8)
   - Private Class A (10.0.0.0/8)
   - Private Class B (172.16.0.0/12)
   - Private Class C (192.168.0.0/16)

2. **Duration Limits**: Attack duration capped at 60 seconds

3. **Validation**: IP address format and range validation before execution

4. **Logging**: All attacks are logged with warnings

---

## Backend API

### Endpoint: POST /api/v1/attack/start

**Request Body:**
```json
{
  "attack_type": "port_scan" | "ddos" | "brute_force",
  "target_ip": "127.0.0.1",
  "duration": 30
}
```

**Response:**
```json
{
  "status": "attack_started",
  "type": "port_scan",
  "target": "127.0.0.1",
  "message": "Port scan initiated in background"
}
```

**Error Response (Invalid Target):**
```json
{
  "detail": "Target IP 8.8.8.8 not allowed. Only localhost and private LAN addresses are permitted."
}
```

### Endpoint: GET /api/v1/attack/types

List all available attack types and their descriptions.

**Response:**
```json
{
  "attack_types": [
    {
      "id": "port_scan",
      "name": "Port Scan",
      "description": "Aggressive nmap SYN scan of target ports",
      "requires_duration": false
    },
    {
      "id": "ddos",
      "name": "DDoS Simulation",
      "description": "High-volume TCP connection flooding",
      "requires_duration": true,
      "default_duration": 30
    },
    {
      "id": "brute_force",
      "name": "Brute Force",
      "description": "Repeated failed authentication attempts",
      "requires_duration": true,
      "default_duration": 30
    }
  ]
}
```

---

## Attack Types

### 1. Port Scan
- **Tool**: nmap
- **Command**: `nmap -sS -T5 -p1-1000 --max-retries 1 --host-timeout 30s <target>`
- **Description**: Performs aggressive SYN scan of first 1000 ports
- **Detection**: Should trigger network anomaly detection due to high port scanning volume
- **Requirements**: nmap must be installed and in PATH

**Install nmap:**
- Windows: Download from https://nmap.org/download.html
- Linux: `sudo apt-get install nmap`
- macOS: `brew install nmap`

### 2. DDoS Simulation
- **Tool**: Python socket module
- **Description**: Creates rapid TCP connection attempts across multiple ports
- **Ports Targeted**: 80, 443, 8080, 8443, 22, 3389, 3306, 5432
- **Rate**: ~1000 connections/second
- **Duration**: 5-60 seconds (default 30s)
- **Detection**: Should trigger network traffic spike detection

### 3. Brute Force
- **Tool**: Python socket module
- **Description**: Simulates repeated failed login attempts
- **Ports Targeted**: 22 (SSH), 3389 (RDP)
- **Pattern**: Realistic brute force timing with small delays
- **Duration**: 5-60 seconds (default 30s)
- **Detection**: Should trigger authentication anomaly detection

---

## Testing Instructions

### Prerequisites

1. **Backend Running:**
   ```bash
   cd d:\CyberAttack_EarlyWarning_System
   .\.venv\Scripts\Activate.ps1
   python -m uvicorn main:app --reload
   ```

2. **Frontend Running (Optional):**
   ```bash
   cd frontend
   npm run dev
   ```

3. **For Port Scan - Install nmap:**
   ```bash
   # Check if nmap is installed
   nmap --version
   
   # If not installed, download from https://nmap.org/download.html
   ```

### Method 1: Using Frontend UI

1. Navigate to http://localhost:5173
2. Click on **"Attack Simulator"** tab in the navigation
3. Select attack type (Port Scan, DDoS, or Brute Force)
4. Choose or enter target IP (default: 127.0.0.1)
5. Adjust duration if applicable (for DDoS and Brute Force)
6. Click **"Start Attack Simulation"**
7. Check notification for success/failure
8. View attack in history panel
9. Switch to **"Dashboard"** tab to see detection results

### Method 2: Using curl (Command Line)

#### Port Scan
```bash
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \
  -H "Content-Type: application/json" \
  -d "{\"attack_type\": \"port_scan\", \"target_ip\": \"127.0.0.1\"}"
```

#### DDoS Simulation (30 seconds)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \
  -H "Content-Type: application/json" \
  -d "{\"attack_type\": \"ddos\", \"target_ip\": \"127.0.0.1\", \"duration\": 30}"
```

#### Brute Force (20 seconds)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \
  -H "Content-Type: application/json" \
  -d "{\"attack_type\": \"brute_force\", \"target_ip\": \"192.168.1.1\", \"duration\": 20}"
```

#### List Available Attack Types
```bash
curl http://127.0.0.1:8000/api/v1/attack/types
```

### Method 3: Using PowerShell

```powershell
# Port Scan
$body = @{
    attack_type = "port_scan"
    target_ip = "127.0.0.1"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/attack/start" `
  -Method Post `
  -ContentType "application/json" `
  -Body $body

# DDoS
$body = @{
    attack_type = "ddos"
    target_ip = "127.0.0.1"
    duration = 30
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/attack/start" `
  -Method Post `
  -ContentType "application/json" `
  -Body $body
```

### Method 4: Using Python

```python
import requests

API_URL = "http://127.0.0.1:8000/api/v1/attack/start"

# Port Scan
response = requests.post(API_URL, json={
    "attack_type": "port_scan",
    "target_ip": "127.0.0.1"
})
print(response.json())

# DDoS
response = requests.post(API_URL, json={
    "attack_type": "ddos",
    "target_ip": "127.0.0.1",
    "duration": 30
})
print(response.json())

# Brute Force
response = requests.post(API_URL, json={
    "attack_type": "brute_force",
    "target_ip": "127.0.0.1",
    "duration": 20
})
print(response.json())
```

---

## End-to-End Testing Workflow

### Step 1: Start Backend
```bash
cd d:\CyberAttack_EarlyWarning_System
.\.venv\Scripts\Activate.ps1
python -m uvicorn main:app --reload
```

Expected console output:
```
INFO:     Uvicorn running on http://127.0.0.1:8000
INFO:     Application startup event triggered
INFO:     Background monitor started successfully
```

### Step 2: Start Frontend
```bash
cd frontend
npm run dev
```

Expected output:
```
VITE v5.3.1  ready in 500 ms
➜  Local:   http://localhost:5173/
```

### Step 3: Open Dashboard
Navigate to http://localhost:5173 - you should see the live monitoring dashboard with current risk scores.

### Step 4: Launch Attack
1. Click **"Attack Simulator"** tab
2. Select **"DDoS Simulation"**
3. Keep default target: **127.0.0.1**
4. Set duration: **30 seconds**
5. Click **"Start Attack Simulation"**

You should see:
- ✅ Green notification: "DDoS Simulation attack started successfully!"
- Attack appears in history panel

### Step 5: Check Backend Logs
In backend terminal, you should see:
```
WARNING:  ⚠️  Attack simulation requested: ddos -> 127.0.0.1
WARNING:  THIS IS FOR EDUCATIONAL TESTING ONLY
WARNING:  ⚠️  [DDoS] Starting DDoS simulation against 127.0.0.1
INFO:     [DDoS] Completed: 30000 connections in 30.1s (997 conn/s)
```

### Step 6: Verify Detection
1. Switch back to **"Dashboard"** tab
2. Wait 5-10 seconds for background monitor to update
3. Check if risk scores increased:
   - Network risk should spike due to abnormal traffic
   - Final risk score should increase
   - Alert may be generated if threshold exceeded

### Step 7: Check Alerts
Scroll down to "Recent Alerts" section to see if an alert was triggered.

### Step 8: Repeat with Other Attack Types
Test Port Scan and Brute Force to verify all attack types work correctly.

---

## Troubleshooting

### Issue: "nmap not found"
**Solution:** Install nmap:
- Windows: https://nmap.org/download.html (use installer)
- Ensure nmap is added to PATH
- Restart terminal after installation
- Test: `nmap --version`

### Issue: "Target IP not allowed"
**Solution:** The IP address is outside allowed ranges. Only use:
- 127.0.0.1 (localhost)
- 10.x.x.x
- 172.16-31.x.x
- 192.168.x.x

### Issue: "Cannot connect to backend"
**Solution:**
1. Ensure backend is running: `python -m uvicorn main:app --reload`
2. Check backend is on http://127.0.0.1:8000
3. Verify no firewall blocking

### Issue: "Attack started but no traffic detected"
**Solution:**
1. Wait 10-15 seconds for background monitor cycle
2. Check backend logs for completion messages
3. Verify packet capture is working (requires admin on Windows)
4. For port scan, ensure nmap completed successfully

### Issue: "Frontend shows error"
**Solution:**
1. Check browser console (F12) for errors
2. Verify frontend axios timeout settings
3. Clear browser cache
4. Check CORS settings in backend

---

## Expected Behavior

### Successful Attack Simulation

**Backend Logs:**
```
WARNING:  ⚠️  ATTACK SIMULATOR INITIALIZED - FOR EDUCATIONAL TESTING ONLY
WARNING:  ⚠️  Attack simulation requested: ddos -> 127.0.0.1
WARNING:  THIS IS FOR EDUCATIONAL TESTING ONLY
WARNING:  ⚠️  [DDoS] Starting DDoS simulation against 127.0.0.1
INFO:     [DDoS] Completed: 30000 connections in 30.1s (997 conn/s)
```

**Frontend:**
- Green toast notification
- Attack listed in history
- Status badge shows "✓ Started"

**Dashboard Impact:**
- Network risk increases during attack
- Final risk composite score updates
- May generate alert if threshold exceeded
- Risk history chart shows spike

---

## Architecture Notes

### Non-Blocking Design
All attacks run in background daemon threads using Python's `threading` module. This ensures:
- FastAPI endpoint returns immediately
- No request timeout issues
- Multiple simultaneous attacks possible
- Server remains responsive

### Thread Safety
- Each attack gets its own thread
- No shared state between attacks
- Daemon threads auto-cleanup on shutdown

### Integration with Monitoring
The attack traffic is **real** and will be captured by:
1. **PacketCaptureService**: Scapy captures the packets
2. **NetworkRiskModel**: XGBoost analyzes traffic patterns
3. **BackgroundMonitor**: Continuously updates risk scores
4. **LateFusionService**: Combines signals and generates alerts

---

## Files Modified/Created

### Backend
- ✅ `app/attack/__init__.py` - Module initialization
- ✅ `app/attack/attack_service.py` - Attack simulation logic
- ✅ `app/api/v1/attack.py` - API endpoints
- ✅ `app/api/router.py` - Router registration

### Frontend
- ✅ `frontend/src/components/AttackSimulator.jsx` - UI component
- ✅ `frontend/src/App.jsx` - Navigation integration
- ✅ `frontend/src/index.css` - Animation styles

### Documentation
- ✅ `ATTACK_SIMULATOR.md` - This file

---

## Security Considerations

### What Makes This Safe

1. **Whitelist Validation**: Only private/local IPs allowed
2. **No External Attacks**: Public IPs are blocked
3. **Duration Limits**: Maximum 60 seconds
4. **Educational Purpose**: Clear warnings throughout
5. **Controlled Environment**: Designed for testing only

### Legal Disclaimer

This attack simulator is provided for **educational and testing purposes only**. Users are responsible for:
- Only targeting systems they own
- Obtaining proper authorization
- Complying with local laws and regulations
- Understanding that unauthorized access is illegal

The developers assume no liability for misuse of this tool.

---

## Next Steps

### Enhancements You Could Add

1. **Attack Profiles**: Pre-configured attack scenarios
2. **Scheduled Attacks**: Cron-like attack scheduling
3. **Attack Chaining**: Combine multiple attack types
4. **Custom Parameters**: More fine-grained control
5. **Attack Reports**: Detailed post-attack analysis
6. **Real-time Metrics**: Live attack progress tracking
7. **Packet Capture**: Save attack traffic for analysis

---

## Support

For issues or questions:
1. Check troubleshooting section above
2. Review backend logs for errors
3. Verify all prerequisites are met
4. Test with curl first before using UI

---

**Happy Testing! 🔒**
