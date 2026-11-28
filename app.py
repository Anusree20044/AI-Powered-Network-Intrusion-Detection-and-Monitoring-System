from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.requests import Request
from services.monitor import monitor
from services.database import Database, init_db
from services.network_scanner import scanner, logger
import uvicorn
import os

app = FastAPI(title="Network Intrusion Monitoring System")

# Initialize DB
init_db()

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# Templates
templates = Jinja2Templates(directory="templates")

# Wire up the monitor → scanner sniff pipeline
# The monitor background thread detects anomalous traffic and auto-triggers the scanner's sniffer
monitor.set_sniff_callback(scanner.mitigate_active_ddos)
monitor.start_monitoring()

@app.get("/")
async def dashboard(request: Request):
    return templates.TemplateResponse(request, "index.html")

@app.get("/api/stats")
async def get_stats():
    return monitor.get_network_stats()

@app.get("/api/dashboard-sync")
async def dashboard_sync():
    """Consolidated endpoint to reduce frontend polling requests"""
    try:
        from services.network_scanner import ACTIVE_SESSION_ID
        logs = Database.get_session_logs(ACTIVE_SESSION_ID)
        logs = logs[-50:]  # Only send most recent 50 logs per tick
    except Exception:
        logs = []
        
    return {
        "stats": monitor.get_network_stats(),
        "alerts": monitor.get_alerts(),
        "devices_data": {
            "devices": scanner.get_devices(),
            "count": scanner.get_device_count(),
            "hotspot_active": monitor.get_network_stats().get("hotspot_active", False)
        },
        "intrusions": scanner.get_intrusions(),
        "history": logs
    }

@app.get("/api/history")
async def get_history():
    return monitor.get_history()

@app.get("/api/system-logs")
async def get_system_logs():
    try:
        from services.network_scanner import ACTIVE_SESSION_ID
        logs = Database.get_session_logs(ACTIVE_SESSION_ID)
        return list(reversed(logs))
    except Exception as e:
        print(f"Error reading logs: {e}")
        return []

@app.get("/api/sessions")
async def get_sessions():
    try:
        from services.database import Database
        return Database.get_all_sessions()
    except Exception as e:
        print(f"Error reading sessions: {e}")
        return []

@app.get("/api/system-logs/{session_id}")
async def get_session_logs_by_id(session_id: int):
    try:
        from services.database import Database
        logs = Database.get_session_logs(session_id)
        return list(reversed(logs))
    except Exception as e:
        print(f"Error reading logs for session: {e}")
        return []

@app.get("/api/alerts")
async def get_alerts():
    return monitor.get_alerts()

@app.get("/api/devices")
async def get_devices():
    """Get list of all detected network devices"""
    hotspot_active = scanner.get_local_ip() is not None
    devices = scanner.get_devices()
    
    # Apply custom names from database
    aliases = Database.get_all_aliases()
    for device in devices:
        mac = device.get('mac', '').upper()
        if mac in aliases:
            device['custom_name'] = aliases[mac]
    
    return {
        "devices": devices,
        "count": scanner.get_device_count(),
        "hotspot_active": hotspot_active
    }

@app.get("/api/intrusions")
async def get_intrusions():
    """Get list of intrusion alerts"""
    return scanner.get_intrusions()

@app.post("/api/devices/trust")
async def trust_device(data: dict):
    """Mark a device as trusted — runs blocking commands in background thread"""
    mac = data.get("mac")
    if mac:
        # Optimistically mark as trusted so the UI updates instantly
        mac_upper = mac.upper()
        if mac_upper in scanner.device_dict:
            scanner.device_dict[mac_upper]['status'] = 'trusted'
            scanner.devices = list(scanner.device_dict.values())
            
        # Run the slow subprocess calls in a background thread
        import asyncio
        asyncio.get_event_loop().run_in_executor(None, scanner.trust_device, mac)
        
        logger.info(f"User Action: Device {mac} trust initiated")
        return {"status": "success", "message": f"Device {mac} trust initiated"}
    return {"status": "error", "message": "MAC address required"}

@app.post("/api/devices/block")
async def block_device(data: dict):
    """Block a device — runs blocking commands in background thread to avoid freezing the server"""
    mac = data.get("mac")
    if mac:
        # Optimistically mark as blocked so the UI updates instantly
        mac_upper = mac.upper()
        if mac_upper in scanner.device_dict:
            scanner.device_dict[mac_upper]['status'] = 'blocked'
            scanner.devices = list(scanner.device_dict.values())

        # Run the slow subprocess calls in a background thread
        import asyncio
        asyncio.get_event_loop().run_in_executor(None, scanner.block_device, mac)

        logger.info(f"User Action: Device {mac} block initiated")
        return {"status": "success", "message": f"Device {mac} block initiated"}
    return {"status": "error", "message": "MAC address required"}

@app.post("/api/devices/unblock")
async def unblock_device(data: dict):
    """Unblock a device and mark as unknown"""
    mac = data.get("mac")
    if mac:
        mac_upper = mac.upper()
        if mac_upper in scanner.device_dict:
            scanner.device_dict[mac_upper]['status'] = 'unknown'
            scanner.devices = list(scanner.device_dict.values())

        import asyncio
        asyncio.get_event_loop().run_in_executor(None, scanner.unblock_device, mac)

        logger.info(f"User Action: Device {mac} unblock initiated")
        return {"status": "success", "message": f"Device {mac} unblock initiated"}
    return {"status": "error", "message": "MAC address required"}

@app.post("/api/devices/rename")
async def rename_device(data: dict):
    """Set a custom name for a device"""
    mac = data.get("mac")
    custom_name = data.get("name")
    if mac and custom_name:
        Database.set_device_alias(mac, custom_name)
        logger.info(f"User Action: Device {mac} was renamed to '{custom_name}'")
        return {"status": "success", "message": f"Device renamed to {custom_name}"}
    return {"status": "error", "message": "MAC address and name required"}

@app.get("/api/devices/aliases")
async def get_aliases():
    """Get all device aliases"""
    return Database.get_all_aliases()

@app.get("/client")
async def client_page(request: Request):
    """Client status page - opened by Laptop 2 during demo"""
    return templates.TemplateResponse(request, "client.html")

@app.get("/api/client-info")
async def get_client_info(request: Request):
    """Get info about the requesting client"""
    client_ip = request.client.host
    
    # Find this client in our device list
    devices = scanner.get_devices()
    client_device = None
    for d in devices:
        if d.get('ip') == client_ip:
            client_device = d
            break
    
    # Get gateway info
    gateway_ip = scanner.get_local_ip()
    
    if client_device:
        return {
            "connected": True,
            "client_ip": client_ip,
            "client_mac": client_device.get('mac', 'Unknown'),
            "client_hostname": client_device.get('hostname', 'Unknown'),
            "client_vendor": client_device.get('vendor', 'Unknown'),
            "client_status": client_device.get('status', 'unknown'),
            "gateway_ip": gateway_ip,
            "network": scanner.get_network_prefix(gateway_ip),
            "device_count": scanner.get_device_count(),
            "online": client_device.get('online', True),
        }
    else:
        return {
            "connected": True,
            "client_ip": client_ip,
            "client_mac": "Resolving...",
            "client_hostname": "Unknown",
            "client_vendor": "Unknown",
            "client_status": "unknown",
            "gateway_ip": gateway_ip,
            "network": scanner.get_network_prefix(gateway_ip),
            "device_count": scanner.get_device_count(),
            "online": True,
        }

@app.get("/api/ping-test")
async def ping_test():
    """Lightweight endpoint for connectivity testing - returns minimal payload"""
    import time as _time
    return {
        "pong": True,
        "server_time": _time.time(),
        "server_ip": scanner.get_local_ip(),
        "bytes": 64
    }


if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
