"""
TCP traffic collector supporting three modes:
  1. "connections": Non-root polling of active TCP sockets via `netstat` (macOS & Linux).
  2. "live": Real-time packet capture via `tcpdump` (requires sudo / BPF permissions).
  3. "simulate": Built-in synthetic TCP event generator (works everywhere for demos).
"""
from collections import Counter, deque
import os
import random
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from palette import (
    classify_port,
    normalize_tcp_flag,
    pick_service_port,
    shape_for_flag,
)

VALID_SOURCES = ("simulate", "connections", "live")
_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")

# Matches common tcpdump IPv4/IPv6 TCP packet lines produced by `tcpdump -l -n -q -tt tcp`
# Example: 1700000000.123456 IP 192.168.1.5.54321 > 142.250.190.78.443: tcp 128
# Verbose flag example: 1700000000.123456 IP 192.168.1.5.54321 > 142.250.190.78.443: Flags [P.], ..., length 128
_TCPDUMP_RE = re.compile(
    r"^(?P<ts>\d+(?:\.\d+)?)\s+(?P<proto>IP6?)\s+"
    r"(?P<src>\S+)\s+>\s+(?P<dst>\S+?):\s+(?P<rest>.+)$"
)
_TCPDUMP_FLAGS_RE = re.compile(r"Flags\s+\[(?P<flags>[^\]]+)\]")
_TCPDUMP_LEN_RE = re.compile(r"(?:length|tcp)\s+(?P<length>\d+)")

# Synthetic traffic profile for "simulate" mode
_SIM_SERVICES: List[Tuple[int, str, float]] = [
    (443, "93.184.216.34", 0.36),
    (80, "104.26.10.228", 0.14),
    (22, "10.0.1.14", 0.10),
    (53, "1.1.1.1", 0.10),
    (5432, "10.0.2.50", 0.08),
    (6379, "10.0.2.51", 0.06),
    (587, "172.217.164.109", 0.05),
    (1883, "10.0.4.20", 0.04),
    (8080, "127.0.0.1", 0.04),
    (3306, "10.0.2.52", 0.03),
]
_SIM_FLAGS: List[Tuple[str, float]] = [
    ("PSH-ACK", 0.30),
    ("ACK", 0.28),
    ("SYN", 0.14),
    ("SYN-ACK", 0.10),
    ("FIN", 0.10),
    ("RST", 0.05),
    ("LISTEN", 0.03),
]


def _split_host_port(endpoint: str) -> Tuple[str, int]:
    """Parse an IP:port (Linux) or IP.port (macOS/BSD) endpoint string."""
    ep = endpoint.strip()
    if not ep or ep in ("*.*", "*"):
        return "*", 0

    # Bracketed IPv6 [::1]:443
    if ep.startswith("[") and "]:" in ep:
        host, port_str = ep.rsplit("]:", 1)
        return host[1:], int(port_str) if port_str.isdigit() else 0

    # macOS netstat and tcpdump use ".<port>" even for IPv6 (e.g. ::1.443, fe80::1%en0.443)
    if "." in ep:
        host, last = ep.rsplit(".", 1)
        if last == "*":
            return host, 0
        if last.isdigit():
            # Distinguish IPv4 bare address (no port) vs IP.port: IPv4+port has 4 dots.
            if ":" in host or host.count(".") >= 3 or host == "*":
                return host, int(last)

    # Linux netstat / ss uses ":<port>"
    if ":" in ep:
        host, last = ep.rsplit(":", 1)
        if last == "*":
            return host, 0
        if last.isdigit():
            return host, int(last)

    return ep, 0


def build_event(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    raw_flag: str,
    size: int,
    source: str,
    timestamp: Optional[float] = None,
    proto: str = "tcp4",
    raw_state: str = "",
) -> Dict[str, Any]:
    """Build a normalized TCP traffic event dict ready for JSON/SSE streaming."""
    service_port = pick_service_port(src_port, dst_port)
    category, category_label, color = classify_port(service_port)
    flag = normalize_tcp_flag(raw_flag)
    shape = shape_for_flag(flag)
    clamped_size = max(40, min(int(size), 1500))

    return {
        "ts": round(timestamp if timestamp is not None else time.time(), 3),
        "source": source,
        "proto": proto,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "service_port": service_port,
        "category": category,
        "category_label": category_label,
        "color": color,
        "flag": flag,
        "raw_state": raw_state or flag,
        "shape": shape,
        "size": clamped_size,
    }


def parse_netstat_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single line from macOS `netstat -an -p tcp` or Linux `netstat -ant`."""
    parts = line.split()
    if len(parts) < 6:
        return None
    proto = parts[0].lower()
    if not proto.startswith("tcp"):
        return None

    local_addr = parts[3]
    foreign_addr = parts[4]
    state = parts[5].upper()

    src_ip, src_port = _split_host_port(local_addr)
    dst_ip, dst_port = _split_host_port(foreign_addr)

    # Estimate a visual size from recv/send queue bytes if available, else a readable default.
    try:
        recv_q = int(parts[1])
        send_q = int(parts[2])
    except ValueError:
        recv_q, send_q = 0, 0
    queued = recv_q + send_q
    size = min(1500, 180 + queued) if queued > 0 else 0

    return {
        "proto": proto,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "state": state,
        "size": size,
    }


def parse_tcpdump_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse a single line from `tcpdump -l -n -tt tcp`."""
    match = _TCPDUMP_RE.match(line.strip())
    if not match:
        return None

    ts = float(match.group("ts"))
    proto = "tcp6" if match.group("proto") == "IP6" else "tcp4"
    src_ip, src_port = _split_host_port(match.group("src"))
    dst_ip, dst_port = _split_host_port(match.group("dst"))
    rest = match.group("rest")

    flags_match = _TCPDUMP_FLAGS_RE.search(rest)
    raw_flag = flags_match.group("flags") if flags_match else "."

    len_match = _TCPDUMP_LEN_RE.search(rest)
    size = int(len_match.group("length")) if len_match else 64

    return build_event(
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        raw_flag=raw_flag,
        size=size,
        source="live",
        timestamp=ts,
        proto=proto,
        raw_state=raw_flag,
    )


def _weighted_choice(items: List[Tuple[Any, ...]], weight_index: int) -> Any:
    total = sum(item[weight_index] for item in items)
    r = random.random() * total
    upto = 0.0
    for item in items:
        upto += item[weight_index]
        if upto >= r:
            return item
    return items[-1]


def generate_simulated_event() -> Dict[str, Any]:
    """Generate a realistic synthetic TCP event across common ports and flags."""
    # Occasionally emit an ephemeral custom port so users see deterministic port colors too.
    if random.random() < 0.08:
        service_port = random.choice([4200, 6443, 9000, 9090, 11434, 25565, 50051])
        remote_ip = f"198.51.100.{random.randint(2, 250)}"
    else:
        service_port, remote_ip, _ = _weighted_choice(_SIM_SERVICES, 2)

    flag, _ = _weighted_choice(_SIM_FLAGS, 1)
    client_port = random.randint(49152, 65000)

    if flag == "LISTEN":
        src_ip, src_port, dst_ip, dst_port = "0.0.0.0", service_port, "*", 0
        size = random.randint(120, 260)
    elif random.random() < 0.55:
        # Outbound client packet
        src_ip, src_port, dst_ip, dst_port = "192.168.1.42", client_port, remote_ip, service_port
        size = random.randint(60, 1460) if "PSH" in flag or flag == "ACK" else random.randint(52, 140)
    else:
        # Inbound server response
        src_ip, src_port, dst_ip, dst_port = remote_ip, service_port, "192.168.1.42", client_port
        size = random.randint(160, 1500) if "PSH" in flag or flag == "ACK" else random.randint(60, 180)

    return build_event(
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        raw_flag=flag,
        size=size,
        source="simulate",
        proto="tcp4",
        raw_state=flag,
    )


class TrafficCollector:
    """Thread-safe background collector with fan-out subscribers for SSE streaming."""

    def __init__(
        self,
        default_source: str = "simulate",
        interface: Optional[str] = None,
        history_size: int = 240,
    ) -> None:
        if default_source not in VALID_SOURCES:
            default_source = "simulate"
        self.interface = interface if (interface and _IFACE_RE.match(interface)) else None
        self._lock = threading.Lock()
        self._source: str = default_source
        self._last_error: Optional[str] = None
        self._event_id: int = 0
        self._history: Deque[Dict[str, Any]] = deque(maxlen=history_size)
        self._category_counts: Counter = Counter()
        self._flag_counts: Counter = Counter()
        self._total_events: int = 0
        self._total_bytes: int = 0
        self._cond = threading.Condition(self._lock)
        self._stop_event = threading.Event()
        self._worker_generation: int = 0
        self._worker: Optional[threading.Thread] = None
        self._proc: Optional[subprocess.Popen] = None

    def start(self) -> None:
        with self._lock:
            if self._worker and self._worker.is_alive():
                return
            self._stop_event.clear()
            self._start_worker_locked()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._terminate_proc_locked()
            self._cond.notify_all()
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=2.0)

    def _terminate_proc_locked(self) -> None:
        if self._proc and self._proc.poll() is None:
            try:
                self._proc.terminate()
            except OSError:
                pass
        self._proc = None

    def _start_worker_locked(self) -> None:
        self._worker_generation += 1
        gen = self._worker_generation
        source = self._source
        self._worker = threading.Thread(
            target=self._run_loop,
            args=(source, gen),
            daemon=True,
            name=f"pingart-collector-{source}",
        )
        self._worker.start()

    def set_source(self, source: str) -> Tuple[bool, str]:
        if source not in VALID_SOURCES:
            return False, f"Invalid source '{source}'. Choose one of: {', '.join(VALID_SOURCES)}."
        with self._lock:
            if source == self._source and self._worker and self._worker.is_alive():
                return True, source
            self._source = source
            self._last_error = None
            self._terminate_proc_locked()
            self._start_worker_locked()
            self._cond.notify_all()
        return True, source

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "source": self._source,
                "interface": self.interface,
                "last_error": self._last_error,
                "available_sources": {
                    "simulate": True,
                    "connections": shutil.which("netstat") is not None,
                    "live": shutil.which("tcpdump") is not None,
                },
                "stats": self._stats_locked(),
            }

    def _stats_locked(self) -> Dict[str, Any]:
        return {
            "total_events": self._total_events,
            "total_bytes": self._total_bytes,
            "by_category": dict(self._category_counts),
            "by_flag": dict(self._flag_counts),
        }

    def get_snapshot(self, limit: int = 80) -> Dict[str, Any]:
        with self._lock:
            events = list(self._history)[-max(1, min(limit, len(self._history) or 1)):]
            return {
                "source": self._source,
                "last_error": self._last_error,
                "last_id": self._event_id,
                "events": events,
                "stats": self._stats_locked(),
            }

    def reset_stats(self) -> None:
        with self._lock:
            self._history.clear()
            self._category_counts.clear()
            self._flag_counts.clear()
            self._total_events = 0
            self._total_bytes = 0

    def wait_for_events(self, last_id: int, timeout: float = 15.0) -> Tuple[List[Dict[str, Any]], int]:
        """Block briefly until events newer than `last_id` arrive or timeout elapses."""
        with self._cond:
            if self._event_id <= last_id and not self._stop_event.is_set():
                self._cond.wait(timeout=timeout)
            if self._event_id <= last_id:
                return [], self._event_id
            events = [ev for ev in self._history if ev["id"] > last_id]
            return events, self._event_id

    def _publish(self, event: Dict[str, Any], gen: int) -> None:
        with self._cond:
            if gen != self._worker_generation:
                return
            self._event_id += 1
            event["id"] = self._event_id
            self._history.append(event)
            self._category_counts[event["category"]] += 1
            self._flag_counts[event["flag"]] += 1
            self._total_events += 1
            self._total_bytes += event["size"]
            self._cond.notify_all()

    def _set_error(self, message: Optional[str], gen: int) -> None:
        with self._lock:
            if gen == self._worker_generation:
                self._last_error = message

    def _is_current(self, gen: int) -> bool:
        with self._lock:
            return not self._stop_event.is_set() and gen == self._worker_generation

    def _run_loop(self, source: str, gen: int) -> None:
        if source == "simulate":
            self._run_simulate(gen)
        elif source == "connections":
            self._run_connections(gen)
        elif source == "live":
            self._run_tcpdump(gen)

    def _run_simulate(self, gen: int) -> None:
        self._set_error(None, gen)
        while self._is_current(gen):
            event = generate_simulated_event()
            self._publish(event, gen)
            # Emit occasional micro-bursts for organic rhythm.
            delay = random.uniform(0.08, 0.22) if random.random() < 0.35 else random.uniform(0.28, 0.65)
            time.sleep(delay)

    def _run_connections(self, gen: int) -> None:
        if not shutil.which("netstat"):
            self._set_error("netstat not found on this system. Falling back to simulate.", gen)
            self._run_simulate(gen)
            return

        # macOS uses `-an -p tcp`; Linux uses `-ant`.
        is_macos = os.uname().sysname == "Darwin"
        cmd = ["netstat", "-an", "-p", "tcp"] if is_macos else ["netstat", "-ant"]
        prev_states: Dict[Tuple[str, int, str, int], str] = {}
        first_scan = True

        while self._is_current(gen):
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                self._set_error(f"netstat failed: {exc}", gen)
                time.sleep(2.0)
                continue

            if result.returncode != 0:
                self._set_error(result.stderr.strip() or "netstat returned a non-zero exit code.", gen)
                time.sleep(2.0)
                continue

            self._set_error(None, gen)
            current_states: Dict[Tuple[str, int, str, int], str] = {}
            emitted = 0

            for line in result.stdout.splitlines():
                parsed = parse_netstat_line(line)
                if not parsed:
                    continue
                key = (parsed["src_ip"], parsed["src_port"], parsed["dst_ip"], parsed["dst_port"])
                state = parsed["state"]
                current_states[key] = state

                is_new_or_changed = prev_states.get(key) != state
                # On the first scan sample up to 18 active sockets so the canvas fills immediately.
                if (first_scan and emitted < 18) or (not first_scan and is_new_or_changed):
                    size = parsed["size"] or random.randint(140, 620)
                    ev = build_event(
                        src_ip=parsed["src_ip"],
                        src_port=parsed["src_port"],
                        dst_ip=parsed["dst_ip"],
                        dst_port=parsed["dst_port"],
                        raw_flag=state,
                        size=size,
                        source="connections",
                        proto=parsed["proto"],
                        raw_state=state,
                    )
                    self._publish(ev, gen)
                    emitted += 1

            # Also emit a few subtle pulses for ongoing ESTABLISHED connections so the art stays alive.
            if not first_scan and emitted == 0 and current_states:
                sample_items = [
                    (k, st) for k, st in current_states.items() if st in ("ESTABLISHED", "ESTAB")
                ]
                if sample_items:
                    for key, state in random.sample(sample_items, k=min(3, len(sample_items))):
                        src_ip, src_port, dst_ip, dst_port = key
                        ev = build_event(
                            src_ip=src_ip,
                            src_port=src_port,
                            dst_ip=dst_ip,
                            dst_port=dst_port,
                            raw_flag=state,
                            size=random.randint(110, 480),
                            source="connections",
                            proto="tcp4",
                            raw_state=state,
                        )
                        self._publish(ev, gen)

            prev_states = current_states
            first_scan = False
            time.sleep(0.85)

    def _run_tcpdump(self, gen: int) -> None:
        tcpdump_bin = shutil.which("tcpdump")
        if not tcpdump_bin:
            self._set_error("tcpdump is not installed. Switch to Connections or Simulate.", gen)
            return

        cmd = [tcpdump_bin, "-l", "-n", "-tt", "tcp"]
        if self.interface:
            cmd.extend(["-i", self.interface])

        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            self._set_error(f"Could not start tcpdump: {exc}", gen)
            return

        with self._lock:
            if gen != self._worker_generation:
                proc.terminate()
                return
            self._proc = proc

        self._set_error(None, gen)
        stderr_lines: Deque[str] = deque(maxlen=4)

        def _drain_stderr() -> None:
            if not proc.stderr:
                return
            for err_line in proc.stderr:
                cleaned = err_line.strip()
                if cleaned:
                    stderr_lines.append(cleaned)

        err_thread = threading.Thread(target=_drain_stderr, daemon=True)
        err_thread.start()

        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if not self._is_current(gen):
                    break
                event = parse_tcpdump_line(line)
                if event:
                    self._publish(event, gen)
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
            err_thread.join(timeout=0.5)
            with self._lock:
                if self._proc is proc:
                    self._proc = None

        if self._is_current(gen):
            detail = " ".join(stderr_lines)
            if "permission denied" in detail.lower() or "you don't have permission" in detail.lower():
                self._set_error(
                    "Live capture needs packet-capture permissions (run with sudo or use Connections/Simulate).",
                    gen,
                )
            elif detail:
                self._set_error(f"tcpdump stopped: {detail}", gen)
            else:
                self._set_error("tcpdump stopped unexpectedly.", gen)
