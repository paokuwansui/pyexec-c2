import socket
import time

PLUGIN = {
    "name": "Windows Host Probe",
    "commands": ["wping"],
    "platform": "windows",
    "risk": "R1",
    "description": "Python multi-port TCP host probe (no shell ping)",
    "write_disk": False,
}

DEFAULT_PORTS = [80, 443, 22, 445, 3389]


def run(runtime, args):
    host = str(args.get("host", ""))
    raw_ports = args.get("ports") or DEFAULT_PORTS
    if isinstance(raw_ports, str):
        raw_ports = [item for item in raw_ports.replace(" ", ",").split(",") if item]
    ports = [int(item) for item in raw_ports]
    timeout = float(args.get("timeout", 0.8))
    started = time.time()
    results = []
    for port in ports:
        try:
            with socket.create_connection((host, int(port)), timeout=timeout):
                results.append({"port": int(port), "open": True})
        except OSError:
            results.append({"port": int(port), "open": False})
    alive = any(item["open"] for item in results)
    data = {"host": host, "alive": alive, "results": results, "elapsed": round(time.time() - started, 3)}
    runtime.emit(f"{host} alive={alive} open={[r['port'] for r in results if r['open']]}")
    return data
