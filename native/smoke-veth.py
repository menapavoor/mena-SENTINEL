"""Temporary verification, run in a new isolated network/user namespace."""

import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic

root = Path(__file__).resolve().parents[1]
scratch = TemporaryDirectory(prefix="sentinel-veth-")
helper = Path(scratch.name) / "sentinel-capture"
subprocess.run([root / "native" / "build-capture.sh", "sentinel-lab", str(os.getuid()), helper],
               check=True)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


ip("link", "add", "sentinel-lab", "type", "veth", "peer", "name", "sentinel-peer")
ip("addr", "add", "192.0.2.1/30", "dev", "sentinel-lab")
ip("link", "set", "sentinel-lab", "up")
with socket.socket() as server:
    server.bind(("192.0.2.1", 0))
    server.listen()
    server.settimeout(5)
    port = server.getsockname()[1]
    peer_code = """
import socket, subprocess, sys
print('namespace', flush=True)
assert input() == 'connect'
subprocess.run(['ip', 'addr', 'add', '192.0.2.2/30', 'dev', 'sentinel-peer'], check=True)
subprocess.run(['ip', 'link', 'set', 'sentinel-peer', 'up'], check=True)
with socket.create_connection(('192.0.2.1', int(sys.argv[1])), timeout=3):
    pass
"""
    peer = subprocess.Popen(["unshare", "--net", sys.executable, "-u", "-c", peer_code, str(port)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    worker = None
    try:
        assert peer.stdout.readline().strip() == "namespace"
        ip("link", "set", "sentinel-peer", "netns", str(peer.pid))
        denied = subprocess.run([helper, "lo"], capture_output=True, text=True)
        assert denied.returncode == 1 and denied.stdout.startswith("ERROR 1")
        worker = subprocess.Popen([sys.executable, "-m", "sentinel_ids.capture", "sentinel-lab"],
                                  env={**os.environ, "SENTINEL_CAPTURE_HELPER": str(helper)},
                                  stdout=subprocess.PIPE, bufsize=0)
        assert json.loads(worker.stdout.readline()) == {"ready": True}
        children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
        assert len(children) == 1
        status = Path(f"/proc/{children[0]}/status").read_text()
        assert "CapEff:\t0000000000000000" in status and "CapPrm:\t0000000000000000" in status and "NoNewPrivs:\t1" in status
        peer.stdin.write("connect\n")
        peer.stdin.flush()
        server.accept()[0].close()
        assert peer.wait(timeout=3) == 0
        with selectors.DefaultSelector() as selector:
            selector.register(worker.stdout, selectors.EVENT_READ)
            deadline = monotonic() + 4
            while monotonic() < deadline and selector.select(1):
                event = json.loads(worker.stdout.readline())
                if event.get("event_type") == "connection_attempt" and event.get("destination_port") == port:
                    assert event["source_ip"] == "192.0.2.2" and event["interface"] == "sentinel-lab"
                    print("Verified real TCP SYN over isolated veth and zero effective helper capabilities after bind.")
                    break
            else:
                raise AssertionError("No veth SYN was captured")
    finally:
        if worker is not None:
            worker.terminate()
            assert worker.wait(timeout=5) == 0
        if peer.poll() is None:
            peer.terminate()
            peer.wait(timeout=5)
