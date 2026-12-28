"""
pingart.live — Flask web app that turns TCP network traffic into live abstract art.

Run locally:
    python3 app.py

Optional environment variables:
    PINGART_SOURCE=connections|simulate|live   (default: connections)
    PINGART_INTERFACE=en0                      (optional tcpdump interface for live mode)
    PORT=5000                                  (HTTP port)
"""
import atexit
import json
import os
from typing import Iterator

from flask import Flask, Response, jsonify, render_template, request, stream_with_context

from palette import get_palette_metadata
from traffic import TrafficCollector

app = Flask(__name__)

default_source = os.environ.get("PINGART_SOURCE", "connections").strip().lower()
capture_interface = os.environ.get("PINGART_INTERFACE", "").strip() or None

collector = TrafficCollector(
    default_source=default_source,
    interface=capture_interface,
)
collector.start()
atexit.register(collector.stop)


@app.route("/")
def index():
    """Main interactive canvas page."""
    return render_template(
        "index.html",
        palette=get_palette_metadata(),
        status=collector.get_status(),
    )


@app.route("/about")
def about():
    """Explain how TCP ports and flags map to colors and shapes."""
    return render_template(
        "about.html",
        palette=get_palette_metadata(),
    )


@app.route("/api/palette")
def api_palette():
    """Return the port-color and flag-shape legend."""
    return jsonify(get_palette_metadata())


@app.route("/api/snapshot")
def api_snapshot():
    """Return recent TCP events and traffic statistics."""
    limit = request.args.get("limit", default=80, type=int)
    return jsonify(collector.get_snapshot(limit=limit))


@app.route("/api/source", methods=["GET", "POST"])
def api_source():
    """Get collector status or switch the active capture source."""
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        requested = str(payload.get("source", "")).strip().lower()
        ok, message = collector.set_source(requested)
        if not ok:
            return jsonify({"ok": False, "error": message}), 400
    return jsonify({"ok": True, **collector.get_status()})


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Reset server-side event history and stats."""
    collector.reset_stats()
    return jsonify({"ok": True})


@app.route("/api/stream")
def api_stream():
    """Stream normalized TCP traffic events over Server-Sent Events (SSE)."""
    initial_id = request.args.get("since", default=None, type=int)
    if initial_id is None:
        header_id = request.headers.get("Last-Event-ID", "")
        initial_id = int(header_id) if header_id.isdigit() else collector.get_snapshot(limit=1)["last_id"]

    def event_generator() -> Iterator[str]:
        last_id = initial_id
        yield f"event: status\ndata: {json.dumps(collector.get_status())}\n\n"
        while True:
            events, last_id = collector.wait_for_events(last_id, timeout=2.5)
            if events:
                for ev in events:
                    yield f"id: {ev['id']}\ndata: {json.dumps(ev)}\n\n"
            else:
                # Keepalive + fresh status (surfaces tcpdump permission errors quickly).
                yield f"event: status\ndata: {json.dumps(collector.get_status())}\n\n"

    headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    }
    return Response(
        stream_with_context(event_generator()),
        mimetype="text/event-stream",
        headers=headers,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    # Disable the auto-reloader so the background collector only runs once.
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
