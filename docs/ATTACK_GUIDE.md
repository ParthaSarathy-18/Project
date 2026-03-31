# Advanced Attack Simulator Guide

## Overview
The enhanced Attack Simulator now provides **8 realistic network attacks** that generate actual network traffic detectable by the monitoring system.

## Available Attack Types

### 1. **Port Scan** 🔍
- **Type:** Network reconnaissance
- **Behavior:** Rapid sequential probing of ports 1-1000
- **Detection:** Unusual port access pattern, many failed connections
- **Network Feature Impact:** High number of SYN packets without completion
- **Characteristics:**
  - Systematic port enumeration
  - Quick timeouts (50ms per port)
  - Multiple ports scanned per second

### 2. **SYN Flood** 🌊
- **Type:** Network-layer DoS attack
- **Behavior:** Sends many TCP SYN packets to target ports without completing handshake
- **Detection:** Many half-open connections, high SYN-to-ACK ratio
- **Network Feature Impact:** Unusual number of SYN flags
- **Characteristics:**
  - 20 SYN attempts per port per iteration
  - Multiple target ports (80, 443, 8080, 22)
  - Very short timeouts (10ms) for rapid fire
  - Duration: 5-60 seconds (configurable)

### 3. **UDP Flood** 📡
- **Type:** Network-layer DoS attack
- **Behavior:** Sends massive volume of UDP packets to random high ports
- **Detection:** Unusual UDP traffic spike, many unreachable messages
- **Network Feature Impact:** High UDP packet count, diverse port distribution
- **Characteristics:**
  - 30 port targets per iteration
  - Variable payload sizes (512-1472 bytes)
  - Random high port selection (1024-65535)
  - Rapid burst pattern with 20ms intervals

### 4. **HTTP Flood** 🌐
- **Type:** Application-layer DoS attack
- **Behavior:** Rapid HTTP GET/POST requests targeting multiple paths
- **Detection:** Unusual HTTP traffic spike, repeated requests from same source
- **Network Feature Impact:** High connection count, consistent payload size
- **Characteristics:**
  - 10 requests per connection
  - Multiple endpoint targets (/, /index.html, /api, /admin, /login)
  - Consistent User-Agent header
  - Rapid connection cycling

### 5. **Slowloris** 🐢
- **Type:** Application-layer DoS attack (resource exhaustion)
- **Behavior:** Maintains slow, incomplete HTTP connections to exhaust server resources
- **Detection:** Unusual packet timing, incomplete HTTP headers, long connection hold times
- **Network Feature Impact:** Long-lived connections with minimal data transfer
- **Characteristics:**
  - 20 simultaneous slow connections
  - Periodic partial HTTP headers sent
  - Connection hold time (seconds to minutes)
  - Low bandwidth consumption, high resource impact

### 6. **DDoS Simulation** 💥
- **Type:** Network-layer DoS attack
- **Behavior:** Rapid TCP connection attempts to common server ports
- **Detection:** Abnormal connection spike, failed connections
- **Network Feature Impact:** High SYN packet rate, connection resets
- **Characteristics:**
  - 10 connections per iteration
  - Multiple target ports (80, 443, 8080, 22, 3306, 5432)
  - Very short timeouts (100ms)
  - Rapid iteration (10ms delay between batches)

### 7. **Brute Force** 🔐
- **Type:** Authentication attack
- **Behavior:** Repeated failed login attempts to authentication ports
- **Detection:** Multiple failed authentication attempts from same source
- **Network Feature Impact:** Failed connection patterns, repeated port access
- **Characteristics:**
  - Common usernames (admin, root, user, test, guest)
  - Target ports: SSH (22), RDP (3389), SSH alternate (2222)
  - ~50 attempts per second
  - Sustained pattern over duration

### 8. **DNS Flood** 🔸
- **Type:** Network-layer DoS attack (protocol-specific)
- **Behavior:** High volume of DNS A record queries
- **Detection:** Unusual DNS traffic spike, query timeouts
- **Network Feature Impact:** High UDP traffic on port 53, diverse domain queries
- **Characteristics:**
  - 50 queries per iteration
  - Random domain name generation (dns[XXXXX].com format)
  - Standard DNS A record queries
  - Low latency interval (50ms between batches)

## How to Use

### Via Web Interface
1. Navigate to the **Attack Simulator** tab in the frontend dashboard
2. Select an attack type from the grid
3. Set the **Target IP** (localhost by default)
4. Adjust **Duration** slider (5-60 seconds)
5. Click **"Start Attack Simulation"**
6. Monitor the **Attack History** panel for confirmation

### Via API
```bash
curl -X POST http://127.0.0.1:8000/api/v1/attack/start \
  -H "Content-Type: application/json" \
  -d '{
    "attack_type": "syn_flood",
    "target_ip": "127.0.0.1",
    "duration": 30
  }'
```

### Available Attack Types for API
- `port_scan` - Port enumeration
- `syn_flood` - TCP SYN flooding
- `udp_flood` - UDP packet flooding
- `http_flood` - HTTP request flooding
- `slowloris` - Slow HTTP resource exhaustion
- `ddos` - TCP connection flooding
- `brute_force` - Authentication attempts
- `dns_flood` - DNS query flooding

### Get Attack Type Information
```bash
curl http://127.0.0.1:8000/api/v1/attack/types
```

## Safety Features

✅ **IP Validation:** Only allows localhost and private LAN addresses
- `127.0.0.0/8` - Loopback
- `10.0.0.0/8` - Private Class A
- `172.16.0.0/12` - Private Class B  
- `192.168.0.0/16` - Private Class C

✅ **Duration Control:** Maximum attack duration capped at 60 seconds

✅ **Background Execution:** All attacks run as background daemon threads to avoid blocking the API

✅ **Resource Management:** Built-in delays and throttling to prevent system exhaustion

## Expected Detection Results

When running attacks, you should observe:

1. **Network Traffic Increase:** Packet capture will show increased packet counts
2. **Protocol Distribution Changes:** Shift in traffic types (TCP, UDP, DNS)
3. **Anomaly Detection:** ML model triggers on unusual patterns
4. **Risk Score Change:** Dashboard risk metrics should increase during attacks
5. **Network Features:** Extracted features will reflect the attack characteristics

## Troubleshooting

### Attack Started But No Risk Increase
- **Check:** Ensure packet capture window overlaps with attack duration
- **Check:** DNS flood requires DNS port (53) to be accessible
- **Check:** HTTP attacks need port 80 to be available
- **Solution:** Try increasing attack duration or using higher-volume attacks (SYN/UDP flood)

### DNS Flood Not Working
- **Note:** Requires port 53 connectivity to test system
- **Alternative:** Use SYN Flood or UDP Flood which use random ports

### Port Scan Not Completing
- **Note:** Scans 1000 ports which may take 30+ seconds
- **Solution:** Increase duration or reduce port range

## Testing Recommendations

For comprehensive testing, try these attack sequences:

1. **Basic Detection Test:**
   - Start with Port Scan (tests reconnaissance detection)
   - Follow with HTTP Flood (tests application-layer detection)

2. **Network Load Test:**
   - Run UDP Flood (tests high-volume detection)
   - Monitor protocol distribution changes

3. **Authentication Test:**
   - Run Brute Force (tests auth attempt detection)

4. **Mixed Attack Simulation:**
   - Sequence multiple attack types
   - Observe how system handles different threat profiles

## Performance Impact

Attack resource usage (per attack):
- **SYN/UDP Flood:** ~10-20 MB/s network traffic
- **HTTP Flood:** ~1-2 MB/s network traffic
- **Slowloris:** ~100 KB/s network traffic
- **DNS Flood:** ~5-10 MB/s network traffic
- **Port Scan:** Variable based on port count
- **Brute Force:** ~1 MB/s network traffic

⚠️ **Note:** Actual impact depends on network interface, system load, and kernel network stack capabilities.

## Advanced Options

### Custom Duration
- Minimum: 5 seconds
- Maximum: 60 seconds
- Recommended: 30-45 seconds for observable results

### Target Selection
- Default: 127.0.0.1 (localhost)
- LAN Testing: 192.168.x.x, 10.x.x.x ranges
- Quick Access: Predefined buttons for common targets

### Monitoring Tips
1. **Keep Dashboard Open:** Watch real-time risk updates
2. **Check Logs:** Backend logs show attack execution details
3. **Review Alerts:** Check if any alerts were generated
4. **Analyze Flows:** Review captured network flows in real-time

## References

- [CICIDS2017 Dataset](https://www.unb.ca/cic/datasets/ids-2017.html) - Baseline attack patterns
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework) - Attack classifications
- [OWASP Top 10](https://owasp.org/www-project-top-ten/) - Additional attack types

---

**Last Updated:** 2024  
**Status:** ✅ All 8 attack types implemented and tested
