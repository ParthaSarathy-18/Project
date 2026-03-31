# Attack Simulator - Quick Start Guide

## 🚀 30-Second Setup

1. **Open Dashboard**
   - Frontend: http://localhost:5173
   - Click "Attack Simulator" tab

2. **Run Your First Attack**
   - Select **SYN Flood** from the grid
   - Keep default target: **127.0.0.1**
   - Set duration: **30s**
   - Click **"Start Attack Simulation"**
   - Watch the Attack History confirm it started

3. **Check Results**
   - Watch the main Dashboard tab
   - Risk scores should increase in real-time
   - Protocol distribution will show changes
   - Alerts may be generated

---

## 8 Available Attacks

| Icon | Name | Best For | Traffic |
|------|------|----------|---------|
| 🔍 | Port Scan | Testing reconnaissance detection | Low-High |
| 🌊 | SYN Flood | Testing TCP anomaly detection | High |
| 📡 | UDP Flood | Testing UDP anomaly detection | High |
| 🌐 | HTTP Flood | Testing web attack detection | Medium |
| 🐢 | Slowloris | Testing resource exhaustion | Low |
| 💥 | DDoS | Testing connection rate anomalies | High |
| 🔐 | Brute Force | Testing auth attack detection | Low-Medium |
| 🔸 | DNS Flood | Testing DNS anomaly detection | High |

---

## Recommended Attack Sequences

### **Quick Demo (5 minutes)**
1. Port Scan (30s) - Shows reconnaissance
2. HTTP Flood (30s) - Shows application attack
3. Check dashboard for risk increases

### **Comprehensive Test (15 minutes)**
1. SYN Flood (30s) - Network-layer attack
2. DDoS (30s) - Connection-based attack  
3. Brute Force (30s) - Auth attack
4. DNS Flood (30s) - Protocol attack
5. Review all alerts generated

### **Resource Exhaustion Test (10 minutes)**
1. Slowloris (60s) - Slow connection holding
2. UDP Flood (30s) - High volume traffic
3. Monitor for resource usage changes

---

## API Quick Reference

### **Start an Attack (cURL)**
```bash
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \
  -H "Content-Type: application/json" \
  -d '{
    "attack_type": "syn_flood",
    "target_ip": "127.0.0.1",
    "duration": 30
  }'
```

### **List Available Attacks**
```bash
curl http://127.0.0.1:8000/api/v1/attack/types | jq
```

### **Valid Attack Types**
- `port_scan` | `syn_flood` | `udp_flood`
- `http_flood` | `slowloris` | `ddos`
- `brute_force` | `dns_flood`

---

## What to Watch For

### **Frontend UI Indicators**
- ✅ Green notification: "Attack started successfully"
- 📝 Attack appears in History panel
- ⏱️ Shows timestamp and status

### **Dashboard Indicators**
- 📊 Network flows increase
- 📈 Risk scores rise
- 🔴 Alerts may appear
- 📋 Protocol distribution changes

### **Backend Logs**
- `[ATTACK_NAME] Initiating against IP for Xs`
- `[ATTACK_NAME] Generated N packets/connections`

---

## Settings Guide

### **Duration (5-60 seconds)**
- **Short (5s):** Quick validation
- **Medium (30s):** Normal testing
- **Long (60s):** Comprehensive testing for slow patterns

### **Target IP**
- **127.0.0.1** (recommended) - Local loopback
- **192.168.x.x** - Local network testing
- **10.0.0.x** - Private network testing

### **Quick Targets**
Buttons provided for common targets:
- Localhost (127.0.0.1)
- Local Network (192.168.1.1)
- Alternative (10.0.0.1)

---

## Troubleshooting

### Problem: No Risk Increase After Attack
**Solution:**
- Ensure packet capture window timing overlaps
- Use longer duration (30+ seconds)
- Try UDP or SYN flood (higher traffic volume)
- Check if models are loaded properly

### Problem: Attack Started But Doesn't Appear in History
**Solution:**
- Refresh browser page
- Check backend logs: `python main.py` output
- Verify network connectivity

### Problem: Can't Connect to API
**Solution:**
- Verify backend running: `http://127.0.0.1:8000/health`
- Check port 8000 not in use
- Restart backend: `python main.py`

### Problem: Frontend Layout Looks Wrong
**Solution:**
- Clear browser cache (Ctrl+Shift+Delete)
- Restart Vite server in frontend directory
- Check if port 5173 is available

---

## Tips & Tricks

### **Best Practices**
1. Start with 30-second duration attacks
2. Wait 10 seconds between attacks for capture window to reset
3. Keep dashboard open to watch in real-time
4. Use combinations of attacks for comprehensive testing

### **Performance Tips**
- UDP/SYN floods generate most traffic (easiest to detect)
- Port scan takes longer (1000 ports)
- Slowloris generates minimal traffic but tests resource limits
- Run on quiet network for cleaner results

### **Testing Tips**
- Port Scan first (shows reconnaissance)
- SYN Flood second (shows network attack)
- DDoS third (shows connection attack)
- HTTP Flood fourth (shows application attack)
- This sequence shows full attack spectrum

---

## API Integration Example

### **Python**
```python
import requests

url = "http://127.0.0.1:8000/api/v1/attack/start"
payload = {
    "attack_type": "syn_flood",
    "target_ip": "127.0.0.1",
    "duration": 30
}
response = requests.post(url, json=payload)
print(response.json())
```

### **JavaScript**
```javascript
fetch("http://127.0.0.1:8000/api/v1/attack/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
        attack_type: "syn_flood",
        target_ip: "127.0.0.1",
        duration: 30
    })
})
.then(r => r.json())
.then(d => console.log(d));
```

---

## Safety Reminders

⚠️ **These are REAL attack simulations**
- Only use against localhost/private networks
- Public IP addresses are blocked automatically
- Ensure you have proper authorization
- Don't run on shared/production networks

✅ **Automatic Safeguards**
- IP validation: Localhost/LAN only
- Duration limit: Maximum 60 seconds
- Throttling: Built-in delays prevent exhaustion
- Non-blocking: Background thread execution

---

## File Locations

- **Frontend:** `frontend/src/components/AttackSimulator.jsx`
- **Backend:** `app/attack/attack_service.py`
- **API Endpoints:** `app/api/v1/attack.py`
- **Documentation:** `ATTACK_GUIDE.md`, `ATTACK_SIMULATOR_UPGRADE.md`

---

## Support Resources

1. **View Attack Guide:** [ATTACK_GUIDE.md](ATTACK_GUIDE.md)
2. **View Implementation Details:** [ATTACK_SIMULATOR_UPGRADE.md](ATTACK_SIMULATOR_UPGRADE.md)
3. **Run Validation Test:** `python test_attack_simulator.py`
4. **Check Backend Logs:** Watch terminal running `python main.py`

---

**Ready to Test?** Go to http://localhost:5173 → Attack Simulator → Select an attack → Click Start! 🚀

**Need Help?** Check ATTACK_GUIDE.md for detailed explanations
