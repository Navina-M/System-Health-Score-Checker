"""
Security Monitoring Module
Checks firewall, antivirus, processes, ports, network connections,
USB devices, and software update status.
"""

import os
import platform
import subprocess
import psutil
import socket
import json
from datetime import datetime


SUSPICIOUS_PROCESS_NAMES = [
    "netcat", "nc", "ncat", "nmap", "wireshark", "tcpdump", "metasploit",
    "msfconsole", "hydra", "john", "hashcat", "aircrack", "ettercap",
    "burpsuite", "sqlmap", "nikto", "wfuzz", "gobuster", "dirb",
    "mimikatz", "pwdump", "fgdump", "wce", "crackmapexec",
    "cobaltstrike", "empire", "merlin", "sliver", "havoc",
    "keylogger", "rat", "backdoor", "rootkit",
    "tor", "proxifier", "proxychains",
]

SUSPICIOUS_PORTS = [
    4444, 1337, 31337, 8888, 9001, 9050, 1080,
    6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667, 6668, 6669,
    12345, 54321, 23, 5900, 5901, 3389,
]


def check_firewall_status() -> dict:
    """Check if the system firewall is active."""
    system = platform.system()
    status = False
    details = ""

    try:
        if system == "Windows":
            result = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],
                capture_output=True, text=True, timeout=10
            )
            status = "ON" in result.stdout.upper()
            details = result.stdout.strip()

        elif system == "Linux":
            result = subprocess.run(
                ["ufw", "status"], capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                status = "active" in result.stdout.lower()
                details = result.stdout.strip()
            else:
                result2 = subprocess.run(
                    ["iptables", "-L", "--line-numbers"],
                    capture_output=True, text=True, timeout=10
                )
                status = result2.returncode == 0 and len(result2.stdout.strip()) > 100
                details = "iptables active" if status else "No firewall detected"

        elif system == "Darwin":
            result = subprocess.run(
                ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
                capture_output=True, text=True, timeout=10
            )
            status = "enabled" in result.stdout.lower()
            details = result.stdout.strip()

    except Exception as e:
        details = f"Could not determine firewall status: {str(e)}"
        status = False

    return {
        "active": status,
        "details": details,
        "platform": system,
        "risk_weight": 0 if status else 25
    }


def check_antivirus_status() -> dict:
    """Check if antivirus software is installed and running."""
    system = platform.system()
    found = []
    status = False

    antivirus_processes = [
        "avast", "avg", "avira", "bitdefender", "kaspersky", "malwarebytes",
        "mcafee", "norton", "symantec", "trend", "eset", "sophos", "webroot",
        "cylance", "crowdstrike", "sentinel", "defender", "msmpeng",
        "clamav", "clamd", "freshclam"
    ]

    try:
        for proc in psutil.process_iter(["name", "pid"]):
            try:
                proc_name = proc.info["name"].lower()
                for av in antivirus_processes:
                    if av in proc_name:
                        found.append(proc.info["name"])
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if system == "Windows":
            try:
                result = subprocess.run(
                    ["powershell", "-Command",
                     "Get-MpComputerStatus | Select-Object -ExpandProperty AMServiceEnabled"],
                    capture_output=True, text=True, timeout=10
                )
                if "True" in result.stdout:
                    found.append("Windows Defender")
            except Exception:
                pass

        status = len(found) > 0

    except Exception as e:
        return {
            "active": False,
            "programs_found": [],
            "details": f"Error checking antivirus: {str(e)}",
            "risk_weight": 20
        }

    return {
        "active": status,
        "programs_found": list(set(found)),
        "details": f"Found: {', '.join(set(found))}" if found else "No antivirus detected",
        "risk_weight": 0 if status else 20
    }


def get_running_processes() -> dict:
    """Get list of all running processes with details."""
    processes = []
    suspicious = []

    for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
        try:
            info = proc.info
            proc_name_lower = info["name"].lower() if info["name"] else ""

            entry = {
                "pid": info["pid"],
                "name": info["name"],
                "username": info.get("username", "unknown"),
                "cpu_percent": round(info.get("cpu_percent", 0) or 0, 2),
                "memory_percent": round(info.get("memory_percent", 0) or 0, 2),
                "status": info.get("status", "unknown"),
                "suspicious": False
            }

            for sus in SUSPICIOUS_PROCESS_NAMES:
                if sus in proc_name_lower:
                    entry["suspicious"] = True
                    suspicious.append(entry)
                    break

            processes.append(entry)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return {
        "total_count": len(processes),
        "suspicious_count": len(suspicious),
        "suspicious_processes": suspicious[:20],
        "top_cpu": sorted(processes, key=lambda x: x["cpu_percent"], reverse=True)[:10],
        "risk_weight": min(len(suspicious) * 10, 30)
    }


def scan_open_ports() -> dict:
    """Scan for open ports on localhost."""
    open_ports = []
    suspicious_open = []

    common_ports = list(range(1, 1025)) + [3306, 5432, 6379, 8080, 8443, 8888, 9000, 9001, 9090, 27017]
    common_ports = list(set(common_ports))

    for port in common_ports[:200]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)
            result = sock.connect_ex(("127.0.0.1", port))
            sock.close()
            if result == 0:
                entry = {
                    "port": port,
                    "service": _get_service_name(port),
                    "suspicious": port in SUSPICIOUS_PORTS
                }
                open_ports.append(entry)
                if port in SUSPICIOUS_PORTS:
                    suspicious_open.append(entry)
        except Exception:
            continue

    return {
        "open_ports": open_ports,
        "open_count": len(open_ports),
        "suspicious_ports": suspicious_open,
        "suspicious_count": len(suspicious_open),
        "risk_weight": min(len(suspicious_open) * 15 + max(0, len(open_ports) - 10) * 2, 25)
    }


def _get_service_name(port: int) -> str:
    """Map common port numbers to service names."""
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
        4444: "Metasploit", 1337: "Hacker-Port", 9050: "Tor"
    }
    return services.get(port, "Unknown")


def get_network_connections() -> dict:
    """Monitor active network connections."""
    connections = []
    external_connections = []
    suspicious_connections = []

    try:
        for conn in psutil.net_connections(kind="inet"):
            try:
                entry = {
                    "fd": conn.fd,
                    "family": str(conn.family),
                    "type": str(conn.type),
                    "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                    "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "",
                    "status": conn.status,
                    "pid": conn.pid
                }

                if conn.raddr and conn.raddr.ip:
                    ip = conn.raddr.ip
                    if not (ip.startswith("127.") or ip.startswith("192.168.") or
                            ip.startswith("10.") or ip.startswith("172.16.") or
                            ip == "::1"):
                        external_connections.append(entry)

                    if conn.raddr.port in SUSPICIOUS_PORTS:
                        entry["reason"] = f"Suspicious port {conn.raddr.port}"
                        suspicious_connections.append(entry)

                connections.append(entry)
            except Exception:
                continue
    except Exception as e:
        return {
            "total": 0,
            "external_count": 0,
            "suspicious_count": 0,
            "connections": [],
            "risk_weight": 0,
            "error": str(e)
        }

    return {
        "total": len(connections),
        "external_count": len(external_connections),
        "suspicious_count": len(suspicious_connections),
        "suspicious_connections": suspicious_connections[:10],
        "external_connections": external_connections[:10],
        "risk_weight": min(len(suspicious_connections) * 10 + len(external_connections) // 5, 20)
    }


def check_usb_devices() -> dict:
    """Detect connected USB devices."""
    devices = []
    system = platform.system()

    try:
        if system == "Linux":
            result = subprocess.run(
                ["lsusb"], capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    if line:
                        devices.append({"description": line.strip(), "suspicious": False})

        elif system == "Windows":
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-PnpDevice -Class USB | Where Status -eq 'OK' | Select-Object FriendlyName | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                try:
                    data = json.loads(result.stdout)
                    if isinstance(data, list):
                        for d in data:
                            devices.append({"description": d.get("FriendlyName", "Unknown"), "suspicious": False})
                    elif isinstance(data, dict):
                        devices.append({"description": data.get("FriendlyName", "Unknown"), "suspicious": False})
                except Exception:
                    pass

        elif system == "Darwin":
            result = subprocess.run(
                ["system_profiler", "SPUSBDataType", "-json"],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0:
                try:
                    data = json.loads(result.stdout)
                    usb_data = data.get("SPUSBDataType", [])
                    for bus in usb_data:
                        items = bus.get("_items", [])
                        for item in items:
                            devices.append({
                                "description": item.get("_name", "Unknown USB Device"),
                                "suspicious": False
                            })
                except Exception:
                    pass

    except Exception as e:
        return {
            "devices": [],
            "count": 0,
            "risk_weight": 0,
            "error": str(e)
        }

    return {
        "devices": devices,
        "count": len(devices),
        "risk_weight": min(len(devices) * 2, 10)
    }


def check_software_updates() -> dict:
    """Check if system software updates are available."""
    system = platform.system()
    updates_available = False
    details = ""
    pending_count = 0

    try:
        if system == "Linux":
            result = subprocess.run(
                ["apt", "list", "--upgradable", "-qq"],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                lines = [l for l in result.stdout.strip().split("\n") if l and "Listing" not in l]
                pending_count = len(lines)
                updates_available = pending_count > 0
                details = f"{pending_count} packages can be upgraded"
            else:
                result2 = subprocess.run(
                    ["yum", "check-update", "--quiet"],
                    capture_output=True, text=True, timeout=30
                )
                pending_count = len([l for l in result2.stdout.strip().split("\n") if l.strip()])
                updates_available = result2.returncode == 100
                details = f"{pending_count} updates available" if updates_available else "System up to date"

        elif system == "Windows":
            result = subprocess.run(
                ["powershell", "-Command",
                 "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates.Count"],
                capture_output=True, text=True, timeout=30
            )
            try:
                pending_count = int(result.stdout.strip())
                updates_available = pending_count > 0
                details = f"{pending_count} Windows updates pending"
            except ValueError:
                details = "Could not determine update status"

        elif system == "Darwin":
            result = subprocess.run(
                ["softwareupdate", "-l"],
                capture_output=True, text=True, timeout=30
            )
            updates_available = "Software Update found" in result.stdout or "recommended" in result.stdout.lower()
            details = result.stdout.strip()[:300]

    except Exception as e:
        details = f"Could not check updates: {str(e)}"

    risk = 0
    if updates_available:
        risk = min(pending_count * 3, 20)

    return {
        "updates_available": updates_available,
        "pending_count": pending_count,
        "details": details,
        "platform": system,
        "risk_weight": risk
    }


def run_full_scan() -> dict:
    """Run a complete security scan and return all results."""
    timestamp = datetime.now().isoformat()

    firewall = check_firewall_status()
    antivirus = check_antivirus_status()
    processes = get_running_processes()
    ports = scan_open_ports()
    network = get_network_connections()
    usb = check_usb_devices()
    updates = check_software_updates()

    return {
        "timestamp": timestamp,
        "platform": platform.system(),
        "hostname": socket.gethostname(),
        "firewall": firewall,
        "antivirus": antivirus,
        "processes": processes,
        "ports": ports,
        "network": network,
        "usb": usb,
        "updates": updates
    }
