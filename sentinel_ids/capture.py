"""Isolated Scapy packet worker. Stdout contains metadata JSON only."""

import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
from uuid import uuid4


SOL_PACKET = 263
PACKET_IGNORE_OUTGOING = 23
ARPHRD_LOOPBACK = 772


def interfaces() -> list[str]:
    return sorted(name for _, name in socket.if_nameindex())


def normalize(packet, interface: str) -> dict | None:
    # Read headers only. ICMP errors can contain another IP and TCP header.
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, _ICMPv6, _IPv6ExtHdr

    layer = packet
    while layer and not isinstance(layer, (IP, IPv6)):
        layer = layer.payload
    ip = layer
    if not isinstance(ip, (IP, IPv6)):
        return None
    if isinstance(ip, IP) and ip.frag:
        return None
    transport = ip.payload
    while isinstance(transport, _IPv6ExtHdr):
        if isinstance(transport, IPv6ExtHdrFragment) and transport.offset:
            return None
        transport = transport.payload
    flags = None
    source_port = destination_port = None
    event_type = "packet"
    if isinstance(transport, TCP):
        protocol = "TCP"
        flags = str(transport.flags)
        source_port, destination_port = transport.sport, transport.dport
        if int(transport.flags) & 0x17 == 0x02:  # SYN set, ACK/RST/FIN clear
            event_type = "connection_attempt"
    elif isinstance(transport, UDP):
        protocol = "UDP"
        source_port, destination_port = transport.sport, transport.dport
        # A stateless capture cannot identify a UDP session start.
    elif isinstance(transport, (ICMP, _ICMPv6)):
        protocol = "ICMP" if isinstance(transport, ICMP) else "ICMPV6"
    else:
        return None
    source = str(ip_address(ip.src.split("%")[0]))
    destination = str(ip_address(ip.dst.split("%")[0]))
    return {
        "event_id": f"capture:{uuid4()}",
        "timestamp": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat(),
        "source_ip": source,
        "destination_ip": destination,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": packet.wirelen or len(packet),
        "tcp_flags": flags,
        "event_type": event_type,
        "interface": interface,
        "event_source": f"scapy:{interface}",
        "capture_mode": "live",
    }


def emit(value: dict) -> None:
    print(json.dumps(value, separators=(",", ":")), flush=True)


def capture(interface: str, excluded_ports: tuple[int, ...] = ()) -> int:
    if interface not in interfaces():
        emit({"error": "Selected interface is unavailable."})
        return 1
    ignore_ports = set(excluded_ports)

    def receive(packet):
        try:
            event = normalize(packet, interface)
        except (ValueError, OverflowError):
            return
        if event is None:
            return
        local = ip_address(event["source_ip"]).is_loopback and ip_address(event["destination_ip"]).is_loopback
        if local and ({event["source_port"], event["destination_port"]} & ignore_ports):
            return
        emit(event)

    configured = os.environ.get("SENTINEL_CAPTURE_HELPER")
    helper = Path(configured or "/usr/local/libexec/sentinel-capture")
    if configured or helper.exists():
        return capture_with_helper(helper, interface, receive)

    try:
        from scapy.all import conf, sniff

        conf.use_pcap = False
        listener = conf.L2listen(iface=interface, promisc=False)
        if listener.ins.getsockname()[3] == ARPHRD_LOOPBACK:
            # Linux presents both an outgoing and an incoming copy on loopback.
            try:
                listener.ins.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
            except OSError:
                listener.close()
                raise
    except PermissionError:
        emit({"error": "Raw packet access denied. Authorize the isolated capture worker for CAP_NET_RAW or use an approved capture launcher.",
              "permission": True})
        return 1
    except ImportError:
        emit({"error": "Scapy is unavailable. Install the project requirements."})
        return 1
    except OSError as exc:
        emit({"error": f"Capture could not open the selected interface: {exc}"})
        return 1

    stopping = False
    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        emit({"ready": True})
        while not stopping:
            sniff(opened_socket=listener, timeout=0.25, store=False, prn=receive,
                  stop_filter=lambda _: stopping)
            if listener.closed:
                emit({"error": "The selected capture interface stopped receiving."})
                return 1
    except BrokenPipeError:
        return 0
    finally:
        listener.close()
    return 0


def capture_with_helper(helper: Path, interface: str, receive) -> int:
    """Decode a bounded stream from the dedicated helper without a raw socket."""
    if not helper.is_absolute():
        emit({"error": "SENTINEL_CAPTURE_HELPER must be an absolute executable path."})
        return 1
    try:
        from scapy.layers.l2 import Ether
        child = subprocess.Popen((str(helper), interface), stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except ImportError:
        emit({"error": "Scapy is unavailable. Install the project requirements."})
        return 1
    except OSError as exc:
        emit({"error": f"Could not launch the capture helper: {exc.strerror}",
              "permission": isinstance(exc, PermissionError)})
        return 1

    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True
        child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        ready = child.stdout.readline(256)
        if ready != b"READY\n":
            fields = ready.decode(errors="replace").strip().split(" ", 2)
            if len(fields) == 3 and fields[0] == "ERROR":
                emit({"error": fields[2], "permission": fields[1] == "1"})
            elif not stopping:
                emit({"error": "Capture helper exited before readiness."})
            return int(not stopping)
        emit({"ready": True})
        while not stopping:
            header = child.stdout.readline(256)
            if not header or stopping:
                break
            seconds, nanos, wire_length, size = map(int, header.split())
            if not 14 <= size <= 256 or size > wire_length:
                raise ValueError("invalid native capture frame")
            frame = child.stdout.read(size)
            if len(frame) != size:
                break
            packet = Ether(frame)
            packet.time = seconds + nanos / 1e9
            packet.wirelen = wire_length
            receive(packet)
        if not stopping:
            emit({"error": "Capture helper stopped receiving."})
        return int(not stopping)
    except BrokenPipeError:
        return 0
    except (ValueError, OSError):
        if not stopping:
            emit({"error": "Capture helper metadata could not be decoded."})
        return int(not stopping)
    finally:
        child.terminate()
        child.wait(timeout=3)
        child.stdout.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    parser.add_argument("--exclude-port", type=int, action="append", default=[])
    args = parser.parse_args()
    raise SystemExit(capture(args.interface, tuple(args.exclude_port)))
