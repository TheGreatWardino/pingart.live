# pingart.live

Project using TCP network traffic to create dynamic abstract art pieces in the browser.

## Quick Start

```bash
cd backend/flask-app
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Traffic Sources

Switch between modes directly in the top toolbar or via `PINGART_SOURCE`:

- **`connections` (default)** — Polls active TCP sockets with `netstat` (no root required on macOS/Linux).
- **`simulate`** — Generates synthetic TCP traffic across all port categories and flags for demos.
- **`live`** — Captures raw TCP packets via `tcpdump` (requires packet-capture privileges, e.g. `sudo PINGART_SOURCE=live python3 app.py` and optional `PINGART_INTERFACE=en0`).

## Port Colors & TCP Flag Shapes

- **Colors** map to TCP port categories (HTTPS, HTTP, SSH, DNS, Email, Databases, Streaming, and deterministic hues for unknown/ephemeral ports).
- **Shapes** map to TCP flags/states (`SYN` ring, `SYN-ACK` double ring, `ACK` circle, `PSH-ACK` square, `FIN` triangle, `RST` diamond, `LISTEN` hexagon).
- **Sizes** scale with packet/payload volume.

> Note: Browsers cannot capture a visitor's raw network traffic directly, so running this app locally reads TCP traffic from your host machine.
