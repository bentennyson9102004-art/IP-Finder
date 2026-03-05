import subprocess
import re
import json
import os
import threading
import time
import socket
import ctypes
import struct
import concurrent.futures
from datetime import datetime
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from typing import Dict, List, Optional

app = FastAPI(title="Lab IP Monitor API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASELINE_FILE = "baseline.json"
DEFAULT_IPS = [f"10.11.74.{i}" for i in range(2, 141)]

# OUI Vendor Lookup
OUI_VENDORS = {
    "AC-DE-48": "HP", "00-1A-4D": "HP", "3C-D9-2B": "HP", "10-1F-74": "HP",
    "F4-39-09": "HP", "00-21-5A": "HP", "80-CE-62": "HP",
    "28-80-23": "Dell", "F8-B1-56": "Dell", "F8-DB-88": "Dell", "00-14-22": "Dell",
    "B0-83-FE": "Dell", "34-17-EB": "Dell", "00-1E-C9": "Dell", "F0-1F-AF": "Dell",
    "A4-1F-72": "Dell", "18-DB-F2": "Dell", "E4-B9-7A": "Dell", "18-03-73": "Dell",
    "98-E7-43": "Dell", "D4-81-D7": "Dell", "C8-4B-D6": "Dell",
    "4C-EB-42": "Intel", "00-1B-21": "Intel", "3C-FD-FE": "Intel",
    "A4-BB-6D": "Intel", "00-1E-67": "Intel",
    "3C-7C-3F": "ASUS", "00-26-18": "ASUS", "74-D0-2B": "ASUS", "1C-B7-2C": "ASUS",
    "D8-CB-8A": "MSI", "00-D8-61": "MSI",
    "1C-69-7A": "Apple", "F0-18-98": "Apple", "AC-BC-32": "Apple",
    "14-7D-DA": "Apple", "A4-5E-60": "Apple", "38-F9-D3": "Apple",
    "BC-85-56": "Samsung", "8C-F5-A3": "Samsung", "94-63-46": "Samsung",
    "A0-C5-89": "Lenovo", "28-D2-44": "Lenovo", "5C-C3-07": "Lenovo",
    "E8-6A-64": "Lenovo", "00-50-04": "Lenovo", "98-FA-9B": "Lenovo",
    "70-5A-0F": "Lenovo", "50-5B-C2": "Lenovo", "54-48-10": "Lenovo",
    "7C-7A-91": "Lenovo", "00-06-1B": "Lenovo",
    "30-E3-7A": "Intel NIC", "08-71-90": "Intel NIC",
    "84-A9-38": "Realtek", "48-5D-60": "Realtek",
    "D0-AB-D5": "Realtek", "FC-44-82": "Realtek",
    "80-30-49": "Acer", "00-01-24": "Acer",
    "E4-54-E8": "Xiaomi", "64-CC-2E": "Xiaomi",
    "00-15-5D": "Microsoft", "00-50-56": "VMware", "08-00-27": "VirtualBox",
}

# ─── Global cache ─────────────────────────────────────────
cached_result = None

# ─── Baseline ─────────────────────────────────────────────
def load_baseline() -> Dict[str, str]:
    if not os.path.exists(BASELINE_FILE):
        baseline = {ip: "" for ip in DEFAULT_IPS}
        save_baseline(baseline)
        return baseline
    with open(BASELINE_FILE, "r") as f:
        return json.load(f)

def save_baseline(data: Dict[str, str]):
    with open(BASELINE_FILE, "w") as f:
        json.dump(data, f, indent=4)

# ─── Network helpers ─────────────────────────────────────
def ping_ip(ip: str) -> bool:
    """Ping with a more generous timeout for reliability."""
    try:
        r = subprocess.run(
            ["ping", "-n", "1", "-w", "500", ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW
        )
        return r.returncode == 0
    except:
        return False

def get_mac_sendarp(ip: str) -> Optional[str]:
    """Use Win32 SendARP to get MAC address for a local IP."""
    try:
        # Convert IP string to binary (network byte order)
        dst_ip = socket.inet_aton(ip)
        dst_ip_val = struct.unpack("!I", dst_ip)[0]
        # On Windows, inet_aton returns network byte order, but SendARP expects host byte order?
        # Actually, SendARP expects IPAddr (ULONG), which is network byte order but stored in a LONG.
        # Let's use inet_addr which is simpler for this.
        ws2_32 = ctypes.windll.ws2_32
        dst_addr = ws2_32.inet_addr(ip.encode('ascii'))
        
        mac = (ctypes.c_ubyte * 6)()
        mac_len = ctypes.c_ulong(6)
        
        iphlpapi = ctypes.windll.iphlpapi
        res = iphlpapi.SendARP(dst_addr, 0, ctypes.byref(mac), ctypes.byref(mac_len))
        
        if res == 0:
            return ":".join(f"{b:02X}" for b in mac)
    except:
        pass
    return None

def parse_arp_table() -> Dict[str, str]:
    """
    Get IP->MAC mappings using a combination of PowerShell (most reliable) 
    and legacy arp -a (fallback).
    """
    result = {}
    
    # Method 1: PowerShell Get-NetNeighbor (Modern, reliable)
    try:
        output = subprocess.check_output(
            ["powershell", "-NoProfile", "Get-NetNeighbor -AddressFamily IPv4 | Select-Object IPAddress, LinkLayerAddress, State | ConvertTo-Json"],
            text=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=5
        )
        if output.strip():
            data = json.loads(output)
            if isinstance(data, dict): data = [data]
            for entry in data:
                ip = entry.get('IPAddress')
                mac = entry.get('LinkLayerAddress')
                state = entry.get('State')
                if ip and mac and mac != "00-00-00-00-00-00":
                    # Prefer Reachable/Permanent states
                    result[ip] = mac.upper().replace('-', ':')
    except:
        pass

    # Method 2: Legacy arp -a
    try:
        output = subprocess.check_output(
            "arp -a", shell=True, text=True,
            creationflags=subprocess.CREATE_NO_WINDOW
        )
        for line in output.split("\n"):
            line = line.strip()
            if not line: continue
            match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{12,17})', line)
            if match:
                ip_cand, mac_cand = match.groups()
                if ip_cand not in result:
                    result[ip_cand] = mac_cand.upper().replace('-', ':')
    except:
        pass
        
    return result

def get_device_info(ip: str, arp_table: Dict[str, str] = None) -> dict:
    """
    Hybrid approach:
    1. SendARP (Win32 API) - Most reliable for local subnet.
    2. ARP Table check (Previously parsed).
    3. nbtstat -a for hostname and MAC fallback.
    4. ping -a as hostname fallback.
    """
    result = {'mac': None, 'hostname': None}
    
    # 1. Direct SendARP (High Priority)
    result['mac'] = get_mac_sendarp(ip)
    
    # 2. ARP Table check (Fallback)
    if not result['mac'] and arp_table and ip in arp_table:
        result['mac'] = arp_table[ip]

    # 3. nbtstat -a
    try:
        output = subprocess.check_output(
            ["nbtstat", "-a", ip],
            text=True, timeout=2,
            creationflags=subprocess.CREATE_NO_WINDOW,
            stderr=subprocess.DEVNULL
        )
        
        # MAC Address extraction if not already found
        if not result['mac']:
            mac_match = re.search(r'MAC Address\s*=\s*([0-9A-Fa-f-]+)', output)
            if mac_match:
                result['mac'] = mac_match.group(1).upper().replace('-', ':')

        
        # Hostname extraction
        for line in output.split('\n'):
            line = line.strip()
            if '<00>' in line and 'UNIQUE' in line:
                name = line.split('<')[0].strip()
                if name and not name.startswith('__'):
                    result['hostname'] = name
                    break
    except:
        pass
    
    # 3. Hostname fallback (ping -a)
    if not result['hostname']:
        try:
            output = subprocess.check_output(
                ["ping", "-n", "1", "-w", "200", "-a", ip],
                text=True, timeout=2,
                creationflags=subprocess.CREATE_NO_WINDOW,
                stderr=subprocess.DEVNULL
            )
            match = re.search(r'Pinging\s+(\S+)\s+\[', output)
            if match and match.group(1) != ip:
                result['hostname'] = match.group(1)
        except:
            pass
    
    return result

def get_vendor(mac: str) -> str:
    if not mac:
        return "—"
    # Normalize MAC for OUI lookup (first 8 chars: XX:XX:XX)
    clean_mac = mac.replace('-', ':').upper()
    return OUI_VENDORS.get(clean_mac[:8], "Unknown Vendor")

# ─── Background scanner thread ───────────────────────────
def get_local_ip_mac_map() -> Dict[str, str]:
    """Get all local IPv4-MAC mappings for this machine."""
    res = {}
    try:
        # Get IPs and their interface names
        output = subprocess.check_output(
            ["powershell", "-NoProfile", "Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress, InterfaceAlias | ConvertTo-Json"],
            text=True, creationflags=subprocess.CREATE_NO_WINDOW
        )
        ips_data = json.loads(output)
        if isinstance(ips_data, dict): ips_data = [ips_data]
        
        # Get MACs for all interfaces
        output_macs = subprocess.check_output(
            ["powershell", "-NoProfile", "Get-NetAdapter | Select-Object Name, MacAddress | ConvertTo-Json"],
            text=True, creationflags=subprocess.CREATE_NO_WINDOW
        )
        macs_data = json.loads(output_macs)
        if isinstance(macs_data, dict): macs_data = [macs_data]
        
        # Build map: Interface Name -> MAC
        if_mac_map = {item['Name']: item['MacAddress'].upper().replace('-', ':') for item in macs_data if item['MacAddress']}
        
        # Build map: IP -> MAC
        for item in ips_data:
            ip = item['IPAddress']
            ifname = item['InterfaceAlias']
            if ifname in if_mac_map:
                res[ip] = if_mac_map[ifname]
    except:
        pass
    return res

# ─── Background scanner thread ───────────────────────────
def scan_network():
    """Full network scan - runs in background thread."""
    global cached_result

    while True:
        try:
            baseline = load_baseline()
            ips = list(baseline.keys())
            
            # Step 0: Get local machine info
            local_map = get_local_ip_mac_map()

            # Step 1: Concurrent ping sweep
            ping_results = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=139) as ex:
                futures = {ex.submit(ping_ip, ip): ip for ip in ips}
                for f in concurrent.futures.as_completed(futures):
                    ping_results[futures[f]] = f.result()

            # Step 1.5: Parse ARP table (now populated by pings)
            arp_table = parse_arp_table()
            
            # Hybrid Discovery: Active if Pinged OR in ARP table
            active_ips = []
            for ip in ips:
                if ping_results.get(ip) or ip in arp_table:
                    active_ips.append(ip)
            
            print(f"[Scan] {len(active_ips)} active discovered (Ping+ARP), fetching info...")

            # Step 2: Hybrid device info for active IPs
            device_info = {}
            if active_ips:
                with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
                    # Pass the arp_table to get_device_info for each IP
                    futures = {ex.submit(get_device_info, ip, arp_table): ip for ip in active_ips}
                    for f in concurrent.futures.as_completed(futures):
                        ip = futures[f]
                        info = f.result()
                        # Override with local MAC if it's this machine
                        if ip in local_map:
                            info['mac'] = local_map[ip]
                            # Use current machine hostname if not resolved
                            if not info['hostname']:
                                info['hostname'] = os.environ.get('COMPUTERNAME', 'Local Scan Hub')
                        device_info[ip] = info

            # Step 3: Build complete report and cache it
            report = []
            active_count = 0
            conflict_count = 0

            for i, ip in enumerate(ips, start=1):
                # Is alive if either pinged or in device_info with a MAC
                info = device_info.get(ip, {'mac': None, 'hostname': None})
                is_alive = ping_results.get(ip, False) or info['mac'] is not None
                
                live_mac = info['mac']
                hostname = info['hostname']
                expected_mac = baseline.get(ip, "")
                
                # Logic upgrade: Detect if local scanner is using a lab IP
                is_local_machine = ip in local_map

                if is_alive:
                    active_count += 1
                    if expected_mac == "":
                        # If unregistered but matches local machine, it's a conflict (Laptop using Desktop IP)
                        if is_local_machine:
                            status = "conflict"
                            conflict_count += 1
                        else:
                            status = "new"
                    elif live_mac and live_mac != expected_mac:
                        status = "conflict"
                        conflict_count += 1
                    else:
                        status = "active"
                else:
                    status = "inactive"

                vendor = get_vendor(live_mac) if live_mac else "—"
                device_type = "Desktop"
                if status == "conflict":
                    if is_local_machine:
                        device_type = "Scanner Laptop (Overlap)"
                    else:
                        device_type = "Laptop (Rogue)"
                elif status == "new":
                    device_type = "Unregistered"

                report.append({
                    "id": i, "name": f"System {i}", "ip": ip,
                    "expected_mac": expected_mac if expected_mac else None,
                    "live_mac": live_mac, "status": status,
                    "hostname": hostname, "vendor": vendor,
                    "device_type": device_type,
                })

            cached_result = {
                "computers": report,
                "summary": {
                    "total": len(ips), "active": active_count,
                    "inactive": len(ips) - active_count,
                    "conflicts": conflict_count,
                    "scan_time": datetime.now().strftime("%I:%M:%S %p"),
                }
            }
            print(f"[Scan] Done — {active_count} active discovered @ {cached_result['summary']['scan_time']}")

        except Exception as e:
            print(f"[Scan error] {e}")

        time.sleep(10)

@app.on_event("startup")
def on_startup():
    t = threading.Thread(target=scan_network, daemon=True)
    t.start()
    print("[Scanner] Background scanner started")

# ─── API (instant from cache) ────────────────────────────
@app.get("/api/status")
async def get_network_status():
    if cached_result is not None:
        return cached_result

    # First request before scan completes
    baseline = load_baseline()
    ips = list(baseline.keys())
    computers = []
    for i, ip in enumerate(ips, start=1):
        expected = baseline[ip]
        computers.append({
            "id": i, "name": f"System {i}", "ip": ip,
            "expected_mac": expected if expected else None,
            "live_mac": None, "status": "inactive", "hostname": None,
            "vendor": "—", "device_type": "Desktop",
        })
    return {
        "computers": computers,
        "summary": {
            "total": len(ips), "active": 0,
            "inactive": len(ips), "conflicts": 0,
            "scan_time": "Scanning...",
        }
    }

@app.post("/api/baseline/update")
async def update_baseline_entry(ip: str, mac: str):
    baseline = load_baseline()
    baseline[ip] = mac.upper()
    save_baseline(baseline)
    return {"message": "Success", "ip": ip, "mac": mac.upper()}

@app.post("/api/reclaim")
async def reclaim_ip(ip: str):
    """
    Force-reclaim an IP from a rogue laptop:
    1. Delete the rogue ARP entry
    2. Set a static ARP entry mapping IP -> legitimate MAC
    3. Ping the gateway to re-announce
    """
    baseline = load_baseline()
    expected_mac = baseline.get(ip)
    
    if not expected_mac:
        return {"success": False, "message": "No baseline MAC registered for this IP. Register the legitimate device first."}
    
    results = []
    try:
        # Step 1: Delete the rogue ARP entry
        subprocess.run(
            ["arp", "-d", ip],
            creationflags=subprocess.CREATE_NO_WINDOW,
            capture_output=True, text=True
        )
        results.append(f"Cleared ARP entry for {ip}")
        
        # Step 2: Set a static ARP entry to the legitimate MAC
        subprocess.run(
            ["arp", "-s", ip, expected_mac],
            creationflags=subprocess.CREATE_NO_WINDOW,
            capture_output=True, text=True
        )
        results.append(f"Set static ARP: {ip} → {expected_mac}")
        
        # Step 3: Ping the gateway to re-announce on the network
        subprocess.run(
            ["ping", "-n", "2", "-w", "200", "10.11.74.1"],
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        results.append("Pinged gateway to re-announce")
        
    except Exception as e:
        return {"success": False, "message": str(e)}
    
    return {"success": True, "message": f"IP {ip} reclaimed! The rogue laptop should lose connectivity.", "details": results}

@app.post("/api/baseline/reset")
async def reset_baseline():
    baseline = {ip: "" for ip in DEFAULT_IPS}
    save_baseline(baseline)
    return {"message": "Baseline reset"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
