"""
Color and shape mapping for TCP traffic types, ports, and flags/states.
"""
import colorsys
from typing import Dict, Any, List, Tuple


# Ordered list of TCP traffic categories shown in the UI legend.
PORT_CATEGORIES: List[Dict[str, Any]] = [
    {
        "id": "https",
        "label": "HTTPS / TLS",
        "ports": [443, 8443],
        "color": "#22d3ee",
        "description": "Encrypted web & API traffic",
    },
    {
        "id": "http",
        "label": "HTTP / Dev Web",
        "ports": [80, 8000, 8080, 3000, 5000, 5173],
        "color": "#f59e0b",
        "description": "Unencrypted web & local dev servers",
    },
    {
        "id": "ssh",
        "label": "SSH / SFTP",
        "ports": [22, 2222],
        "color": "#10b981",
        "description": "Secure shell & remote transfers",
    },
    {
        "id": "dns",
        "label": "DNS",
        "ports": [53, 853],
        "color": "#a855f7",
        "description": "Domain name lookups over TCP/DoT",
    },
    {
        "id": "email",
        "label": "Email",
        "ports": [25, 110, 143, 465, 587, 993, 995],
        "color": "#fb7185",
        "description": "SMTP, IMAP & POP3 mail traffic",
    },
    {
        "id": "database",
        "label": "Databases",
        "ports": [1433, 3306, 5432, 6379, 9200, 27017],
        "color": "#6366f1",
        "description": "Postgres, MySQL, Redis, MongoDB & search",
    },
    {
        "id": "streaming",
        "label": "Data / Streaming",
        "ports": [20, 21, 554, 1883, 1935, 8883],
        "color": "#84cc16",
        "description": "FTP, MQTT & media streams",
    },
    {
        "id": "other",
        "label": "Other / Ephemeral",
        "ports": [],
        "color": "#94a3b8",
        "description": "Unique hue derived from the port number",
    },
]

_PORT_LOOKUP: Dict[int, Dict[str, Any]] = {}
for _cat in PORT_CATEGORIES:
    for _port in _cat["ports"]:
        _PORT_LOOKUP[_port] = _cat


# Basic geometric shapes mapped to TCP flags (from tcpdump) or socket states (from netstat).
SHAPE_LEGEND: List[Dict[str, str]] = [
    {"flag": "SYN", "shape": "ring", "label": "Ring", "meaning": "New connection request"},
    {"flag": "SYN-ACK", "shape": "double_ring", "label": "Double Ring", "meaning": "Handshake accepted"},
    {"flag": "ACK", "shape": "circle", "label": "Circle", "meaning": "Established / steady flow"},
    {"flag": "PSH-ACK", "shape": "square", "label": "Square", "meaning": "Data payload burst"},
    {"flag": "FIN", "shape": "triangle", "label": "Triangle", "meaning": "Graceful close"},
    {"flag": "RST", "shape": "diamond", "label": "Diamond", "meaning": "Connection reset / error"},
    {"flag": "LISTEN", "shape": "hexagon", "label": "Hexagon", "meaning": "Listening socket"},
]

_FLAG_TO_SHAPE: Dict[str, str] = {item["flag"]: item["shape"] for item in SHAPE_LEGEND}

_STATE_TO_FLAG: Dict[str, str] = {
    "SYN_SENT": "SYN",
    "SYN_RECEIVED": "SYN-ACK",
    "SYN_RCVD": "SYN-ACK",
    "SYN_RECV": "SYN-ACK",
    "ESTABLISHED": "ACK",
    "ESTAB": "ACK",
    "FIN_WAIT_1": "FIN",
    "FIN_WAIT_2": "FIN",
    "CLOSE_WAIT": "FIN",
    "CLOSING": "FIN",
    "LAST_ACK": "FIN",
    "TIME_WAIT": "FIN",
    "CLOSED": "RST",
    "LISTEN": "LISTEN",
}


def deterministic_port_color(port: int) -> str:
    """Return a consistent, vibrant hex color for any unknown TCP port."""
    # Golden-angle spacing spreads nearby ports cleanly across the hue wheel.
    hue = ((port * 137.508) % 360.0) / 360.0
    saturation = 0.72
    lightness = 0.62
    r, g, b = colorsys.hls_to_rgb(hue, lightness, saturation)
    return f"#{int(r * 255):02x}{int(g * 255):02x}{int(b * 255):02x}"


def pick_service_port(src_port: int, dst_port: int) -> int:
    """Choose the more meaningful port (preferring known services, then lower port)."""
    if dst_port in _PORT_LOOKUP:
        return dst_port
    if src_port in _PORT_LOOKUP:
        return src_port
    if dst_port > 0 and src_port > 0:
        return min(src_port, dst_port)
    return dst_port or src_port


def classify_port(port: int) -> Tuple[str, str, str]:
    """Return (category_id, category_label, hex_color) for a TCP port."""
    cat = _PORT_LOOKUP.get(port)
    if cat:
        return cat["id"], cat["label"], cat["color"]
    return "other", f"Port {port}", deterministic_port_color(port)


def normalize_tcp_flag(raw_flag: str) -> str:
    """Normalize tcpdump flag strings or netstat TCP state names into canonical flags."""
    upper = (raw_flag or "").strip().upper()
    if upper in _STATE_TO_FLAG:
        return _STATE_TO_FLAG[upper]
    if upper in _FLAG_TO_SHAPE:
        return upper

    # Parse tcpdump bracket flags such as "S", "S.", "P.", "F.", "R", "R.", "."
    if "R" in upper:
        return "RST"
    if "F" in upper:
        return "FIN"
    if "S" in upper and "." in upper:
        return "SYN-ACK"
    if "S" in upper:
        return "SYN"
    if "P" in upper:
        return "PSH-ACK"
    return "ACK"


def shape_for_flag(flag: str) -> str:
    """Return the canvas shape keyword for a canonical TCP flag."""
    return _FLAG_TO_SHAPE.get(flag, "circle")


def get_palette_metadata() -> Dict[str, Any]:
    """Return legend definitions for the frontend UI."""
    return {
        "categories": PORT_CATEGORIES,
        "shapes": SHAPE_LEGEND,
    }
