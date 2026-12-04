"""Compare provider balancers over loopback with stock Xray and Xrust binaries."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import socket
import socketserver
import subprocess
import threading
import time


HOST = "127.0.0.1"
DATA_PORT = 42100
PROBE_PORT = 42101
UDP_PORTS = {"round": 42102, "least-load": 42103}
FAST = "provider-z-edge100"
STEADY = "provider-a-stable"
DEAD = "provider-m-silent"
UNOBSERVED = "cold"
DEFAULT = "profile-first"
FALLBACK = "backup"
PING_CONFIG = {
    "destination": f"http://{HOST}:{PROBE_PORT}/check",
    "interval": "10s",
    "sampling": 1,
    "timeout": "2s",
    "httpMethod": "GET",
}
ROLLING_SAMPLES = {
    FAST: (0.040, 0.260),
    STEADY: (0.320,),
    DEAD: (None, 0.430),
}


def read_exact(connection, count):
    chunks = bytearray()
    while len(chunks) < count:
        chunk = connection.recv(count - len(chunks))
        if not chunk:
            raise EOFError(f"wanted {count} bytes, got {len(chunks)}")
        chunks.extend(chunk)
    return bytes(chunks)


def read_socks_address(connection, address_type):
    length = read_exact(connection, 1)[0] if address_type == 3 else {1: 4, 4: 16}[address_type]
    read_exact(connection, length)
    return int.from_bytes(read_exact(connection, 2), "big")


def read_http_method(connection):
    with connection.makefile("rb") as stream:
        method = stream.readline(4096).split(b" ", 1)[0]
        while stream.readline(4096) not in (b"\r\n", b""):
            pass
        return method


def send_http(connection, header_delay, body_delay, method):
    time.sleep(header_delay)
    connection.sendall(
        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 4\r\n\r\n"
    )
    if method != b"HEAD":
        time.sleep(body_delay)
        connection.sendall(b"test")


def forward_udp(connection, tag):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
        relay.bind((HOST, 0))
        relay.settimeout(3)
        connection.sendall(b"\x05\x00\x00\x01" + socket.inet_aton(HOST)
                           + relay.getsockname()[1].to_bytes(2, "big"))
        request, sender = relay.recvfrom(1024)
        assert request[:3] == b"\x00\x00\x00" and request.endswith(b"echo"), request
        relay.sendto(request[:-4] + b"echo:" + tag.encode() + b"\n", sender)
        connection.recv(1)


class SocksPeer(socketserver.BaseRequestHandler):
    def handle(self):
        connection = self.request
        connection.settimeout(3)
        try:
            version, count = read_exact(connection, 2)
            assert version == 5 and 0 in read_exact(connection, count)
            connection.sendall(b"\x05\x00")
            version, command, _, address_type = read_exact(connection, 4)
            assert version == 5
            port = read_socks_address(connection, address_type)
            peer = self.server.tag
            if command == 3:
                forward_udp(connection, peer)
                return
            assert command == 1
            connection.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            if port == DATA_PORT:
                assert read_exact(connection, 4) == b"echo"
                connection.sendall(b"echo:" + peer.encode() + b"\n")
                return
            assert port == PROBE_PORT
            method = read_http_method(connection)
            if self.server.samples:
                # Preserve the sample order even when two random offsets overlap.
                with self.server.probe_lock:
                    samples = self.server.samples
                    delay = samples[len(self.server.methods) % len(samples)]
                    self.server.methods.append(method)
                    if delay is not None:
                        send_http(connection, delay, 0, method)
                return
            self.server.methods.append(method)
            if peer == FAST:
                send_http(connection, 0.080, 0.020, method)
            elif peer == STEADY:
                send_http(connection, 0.010, 0.320, method)
            # The dead peer ends the probe without HTTP headers but serves app traffic.
        except (EOFError, OSError):
            return


class ConnectivityPeer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        method = read_http_method(self.request)
        self.server.methods.append(method)
        if self.server.tag == "online":
            send_http(self.request, 0, 0, method)


class FixtureServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, handler, tag, samples):
        self.tag = tag
        self.methods = []
        self.samples = samples
        self.probe_lock = threading.Lock()
        super().__init__((HOST, 0), handler)

    @property
    def port(self):
        return self.server_address[1]


@contextmanager
def serve(handler, tag=None, samples=None):
    with FixtureServer(handler, tag, samples) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


@dataclass
class Balancer:
    tag: str
    strategy: str
    selectors: tuple[str, ...]
    fallback: str | None = None
    settings: dict | None = None

    @property
    def host(self):
        return f"{self.tag}.balancer.test"

    def strategy_config(self):
        config = {"type": self.strategy}
        if self.settings is not None:
            config["settings"] = self.settings
        return config


def balancers(mode):
    all_nodes = ("provider-", FAST)
    groups = [
        Balancer("round", "roundRobin", all_nodes),
        Balancer("random", "random", all_nodes),
        Balancer("round-health", "roundRobin", (DEAD, UNOBSERVED), FALLBACK),
        Balancer("random-dead", "random", (DEAD,), FALLBACK),
        Balancer("least-ping", "leastPing", (*all_nodes, UNOBSERVED), FALLBACK),
        Balancer("fast-observed", "leastPing", (FAST,), FALLBACK),
        Balancer("steady-observed", "leastPing", (STEADY,), FALLBACK),
        Balancer("least-load", "leastLoad", all_nodes, FALLBACK),
        Balancer("zero-matches", "roundRobin", ("unmatched-",), FALLBACK),
    ]
    if mode == "burst":
        costs = [{"regexp": True, "match": r"edge\d+"}]
        class_costs = [{"regexp": True, "match": r"^provider-[mz&&m]-", "value": 100}]
        groups.extend([
            Balancer("weighted-load", "leastLoad", all_nodes, FALLBACK, {"costs": costs}),
            Balancer("class-weighted-load", "leastLoad", all_nodes, FALLBACK, {"costs": class_costs}),
            Balancer("max-rtt", "leastLoad", all_nodes, FALLBACK,
                     {"costs": costs, "maxRTT": "220ms"}),
            Balancer("explicit-fallback", "leastLoad", all_nodes, FALLBACK,
                     {"baselines": ["1ms"]}),
            Balancer("default-fallback", "leastLoad", all_nodes, None,
                     {"baselines": ["1ms"]}),
            Balancer("expected-pool", "leastLoad", all_nodes, FALLBACK,
                     {"baselines": ["1ms"], "expected": 2}),
            Balancer("narrow-baseline", "leastLoad", all_nodes, FALLBACK,
                     {"baselines": ["110ms", "1s"], "expected": 1}),
            Balancer("wide-baseline", "leastLoad", all_nodes, FALLBACK,
                     {"baselines": ["1s", "110ms"], "expected": 1}),
        ])
    if mode == "burst-rolling":
        groups.extend([
            Balancer("over-tolerance", "leastLoad", (DEAD,), FALLBACK, {"tolerance": 0.49}),
            Balancer("at-tolerance", "leastLoad", (DEAD,), FALLBACK, {"tolerance": 0.5}),
        ])
    return groups


def probe_config(connectivity, mode):
    settings = PING_CONFIG | {"connectivity": connectivity}
    if mode == "burst-offline":
        del settings["httpMethod"]
    if mode == "burst-rolling":
        settings["sampling"] = 2
    return settings


def xray_config(port, peers, groups, mode, connectivity):
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": HOST, "port": port, "protocol": "socks",
                      "settings": {"udp": True, "ip": HOST}}],
        "outbounds": [
            {"tag": tag, "protocol": "socks", "settings": {"address": HOST, "port": peer.port}}
            for tag, peer in peers.items()
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "udp", "port": str(target), "balancerTag": tag}
                for tag, target in UDP_PORTS.items()
            ] + [
                {"type": "field", "domain": [f"full:{group.host}"], "balancerTag": group.tag}
                for group in groups
            ],
            "balancers": [
                {"tag": group.tag, "selector": group.selectors, "strategy": group.strategy_config()}
                | ({"fallbackTag": group.fallback} if group.fallback else {})
                for group in groups
            ],
        },
    }
    if mode != "simple":
        config["burstObservatory"] = {
            "subjectSelector": ["provider-"],
            "pingConfig": probe_config(connectivity, mode),
        }
    else:
        config["observatory"] = {
            "subjectSelector": ["provider-"],
            "probeURL": PING_CONFIG["destination"],
            "probeInterval": "10s",
            "enableConcurrency": True,
        }
    return config


def xrust_config(port, peers, groups, mode, connectivity):
    # The importer resolves Xray prefix selectors before handing the result to Xrust.
    # Remapped tags deliberately have no common prefixes or original cost labels.
    tags = {tag: f"mapped-{index}" for index, tag in enumerate(peers)}
    outbounds = [
        {"tag": tags[tag], "type": "socks", "server": HOST, "server_port": peer.port}
        for tag, peer in peers.items()
    ]
    for group in groups:
        members = sorted(tag for tag in peers if tag.startswith(group.selectors))
        balancer = {
            "tag": group.tag,
            "type": "xray_balancer",
            "outbounds": [tags[tag] for tag in members],
            "outbound_names": members,
            "default": tags[DEFAULT],
            "observatory": "provider-health",
            "strategy": group.strategy_config(),
        }
        if group.fallback:
            balancer["fallback"] = tags[group.fallback]
        outbounds.append(balancer)

    observatory = {"outbounds": [tags[tag] for tag in (STEADY, DEAD, FAST)]}
    if mode != "simple":
        observatory.update({
            "type": "burst",
            "pingConfig": probe_config(connectivity, mode),
        })
    else:
        observatory.update({
            "type": "simple",
            "probeURL": PING_CONFIG["destination"],
            "probeInterval": "10s",
            "enableConcurrency": True,
        })
    return {
        "log": {"level": "warn"},
        "inbounds": [{"listen": HOST, "listen_port": port, "type": "mixed", "tag": "socks"}],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {"action": "route", "network": "udp", "port": [target], "outbound": tag}
                for tag, target in UDP_PORTS.items()
            ] + [
                {"action": "route", "domain": [group.host], "outbound": group.tag}
                for group in groups
            ],
            "final": tags[DEFAULT],
        },
        "xray_observatories": {"provider-health": observatory},
    }


def socks_target(group):
    host = f"{group}.balancer.test".encode()
    return b"\x03" + bytes([len(host)]) + host + DATA_PORT.to_bytes(2, "big")


def pick(port, group):
    with socket.create_connection((HOST, port), timeout=2) as connection:
        connection.sendall(b"\x05\x01\x00")
        assert read_exact(connection, 2) == b"\x05\x00"
        connection.sendall(b"\x05\x01\x00" + socks_target(group))
        version, status, _, address_type = read_exact(connection, 4)
        assert (version, status) == (5, 0), (group, version, status)
        read_socks_address(connection, address_type)
        connection.sendall(b"echo")
        with connection.makefile("rb") as stream:
            data = stream.readline(256)
        assert data.startswith(b"echo:") and data.endswith(b"\n"), (group, data)
        return data[5:-1].decode()


def pick_udp(port, group):
    with socket.create_connection((HOST, port), timeout=2) as control:
        control.sendall(b"\x05\x01\x00")
        assert read_exact(control, 2) == b"\x05\x00"
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        assert read_exact(control, 4) == b"\x05\x00\x00\x01"
        relay_host = socket.inet_ntoa(read_exact(control, 4))
        relay_port = int.from_bytes(read_exact(control, 2), "big")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2)
            udp.connect((HOST if relay_host == "0.0.0.0" else relay_host, relay_port))
            # Xrust's mixed inbound resolves SOCKS UDP hostnames before routing.
            # Numeric endpoints keep this control independent of the resolver.
            target = socket.inet_aton(HOST) + UDP_PORTS[group].to_bytes(2, "big")
            udp.send(b"\x00\x00\x00\x01" + target + b"echo")
            reply = udp.recv(1024)
        assert reply[:3] == b"\x00\x00\x00" and reply.endswith(b"\n"), reply
        return reply.rsplit(b"echo:", 1)[1][:-1].decode()


def eventually_pick(port, group, expected, timeout=4):
    until = time.monotonic() + timeout
    selected = None
    while time.monotonic() < until:
        selected = pick(port, group)
        if selected == expected:
            return
        time.sleep(0.1)
    raise AssertionError(f"{group}: expected {expected}, got {selected}")


def verify(port, burst):
    eventually_pick(port, "fast-observed", FAST)
    eventually_pick(port, "steady-observed", STEADY)
    eventually_pick(port, "random-dead", FALLBACK)

    def check(group, expected, count=4):
        assert (actual := {pick(port, group) for _ in range(count)}) == expected, (
            group, expected, actual
        )

    lexical = [STEADY, DEAD, FAST]
    assert [pick(port, "round") for _ in range(6)] == lexical * 2
    assert pick_udp(port, "round") == STEADY
    assert pick(port, "round") == DEAD
    assert pick_udp(port, "round") == FAST
    check("random", set(lexical), 64)
    check("round-health", {UNOBSERVED})
    check("random-dead", {FALLBACK})
    check("zero-matches", {FALLBACK})
    check("least-ping", {FAST if burst else STEADY})
    check("least-load", {FAST if burst else STEADY})
    assert pick_udp(port, "least-load") == (FAST if burst else STEADY)
    if burst:
        check("weighted-load", {STEADY})
        check("class-weighted-load", {STEADY})
        check("max-rtt", {FAST})
        check("explicit-fallback", {FALLBACK})
        check("default-fallback", {DEFAULT})
        check("expected-pool", {FAST, STEADY}, 48)
        check("narrow-baseline", {FAST})
        check("wide-baseline", {FAST, STEADY}, 48)


def verify_offline(port, connectivity):
    eventually_pick(port, "fast-observed", FAST)
    eventually_pick(port, "steady-observed", STEADY)
    until = time.monotonic() + 4
    while not connectivity.methods and time.monotonic() < until:
        time.sleep(0.05)
    assert connectivity.methods, "the failure never triggered the direct connectivity check"
    assert pick(port, "least-ping") == STEADY
    assert pick(port, "least-load") == STEADY
    assert [pick(port, "round-health") for _ in range(4)] == [UNOBSERVED, DEAD] * 2
    assert pick(port, "random-dead") == DEAD


def verify_rolling(port):
    # Xray schedules the second probe at a random point in the 20-second
    # window. The fast peer alternates latency while the slow peer is stable.
    eventually_pick(port, "least-load", STEADY, timeout=24)
    assert pick(port, "least-ping") == FAST
    eventually_pick(port, "at-tolerance", DEAD, timeout=24)
    assert pick(port, "over-tolerance") == FALLBACK
    assert pick(port, "at-tolerance") == DEAD


@contextmanager
def run_core(binary, config, port, work, name):
    path = work / f"{name}.json"
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    log_path = work / f"{name}.log"
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen([str(binary), "run", "-c", str(path)], stdout=log, stderr=log)
        try:
            until = time.monotonic() + 5
            while time.monotonic() < until and process.poll() is None:
                try:
                    with socket.create_connection((HOST, port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError(f"{name} did not start; see {log_path}")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def run(binary, build_config, label, work):
    version = subprocess.check_output([str(binary), "version"], encoding="utf-8").splitlines()[0]
    print(version, flush=True)
    for mode in ("simple", "burst", "burst-offline", "burst-rolling"):
        name = f"{label}-{mode}"
        burst = mode != "simple"
        offline = mode == "burst-offline"
        rolling = mode == "burst-rolling"
        method = b"HEAD" if offline else b"GET"
        with ExitStack() as fixtures:
            # Upstream config order is deliberately different from selector order.
            peers = {
                tag: fixtures.enter_context(serve(
                    SocksPeer, tag, ROLLING_SAMPLES.get(tag) if rolling else None
                ))
                for tag in (DEFAULT, FAST, DEAD, STEADY, UNOBSERVED, FALLBACK)
            }
            connectivity = fixtures.enter_context(
                serve(ConnectivityPeer, "offline" if offline else "online")
            )
            with socket.socket() as reservation:
                reservation.bind((HOST, 0))
                port = reservation.getsockname()[1]
            groups = balancers(mode)
            config = build_config(
                port, peers, groups, mode, f"http://{HOST}:{connectivity.port}/"
            )
            with run_core(binary, config, port, work, name):
                if offline:
                    verify_offline(port, connectivity)
                elif rolling:
                    verify_rolling(port)
                else:
                    verify(port, burst)
                for tag in (FAST, DEAD, STEADY):
                    assert set(peers[tag].methods) == {method}, (tag, peers[tag].methods)
                for tag in (UNOBSERVED, DEFAULT, FALLBACK):
                    assert not peers[tag].methods, (tag, peers[tag].methods)
                assert set(connectivity.methods) == ({method} if burst else set())
        print(f"PASS {name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", type=Path)
    parser.add_argument("--xrust", type=Path)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    if not (args.xray or args.xrust):
        parser.error("set --xray, --xrust, or both")
    args.work.mkdir(parents=True, exist_ok=True)
    if args.xray:
        run(args.xray.resolve(), xray_config, "xray", args.work.resolve())
    if args.xrust:
        run(args.xrust.resolve(), xrust_config, "xrust", args.work.resolve())


if __name__ == "__main__":
    main()
