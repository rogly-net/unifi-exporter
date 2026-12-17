"""End to end: datagrams into the app's socket, requests out to a stand-in Loki."""
import json
import queue
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

LINE = "<30>Dec 17 12:00:00 ExampleSwitch 00005e005303,USW-Lite-8-PoE-8.0.8+17876: mcad: mcad[549]: event {}"


class FakeLoki(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.statuses = []  # replies to give first; 204 afterwards
        self.bodies = []  # text to reply with, in the same order
        self.delay = 0
        self.requests = []  # (client port, status, payload)

    def lines(self):
        """Log lines from the pushes that were accepted."""
        return [json.loads(line)["message"] for _, status, payload in self.requests if status == 204
                for stream in payload["streams"] for _, line, *_ in stream["values"]]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keeps connections open, as Loki does

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        time.sleep(self.server.delay)
        status = self.server.statuses.pop(0) if self.server.statuses else 204
        self.server.requests.append((self.client_address[1], status, payload))
        body = self.server.bodies.pop(0).encode() if self.server.bodies else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def wait_for(condition, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


@pytest.fixture
def loki(app, monkeypatch):
    _, LokiExporter = app
    server = FakeLoki()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("LOKI_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(LokiExporter, "RETRY_DELAY", 0)
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def exporter(app, loki, monkeypatch):
    """The running app. Returns (send, stop)."""
    main, _ = app
    monkeypatch.setattr(main, "stop", threading.Event())
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    server.bind(("127.0.0.1", 0))
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    thread = threading.Thread(target=main.serve, args=(server,))
    thread.start()

    def send(message):
        client.sendto(message.encode(), server.getsockname())

    def stop():
        main.stop.set()
        thread.join(timeout=30)
        assert not thread.is_alive()

    yield send, stop
    stop()
    server.close()
    client.close()


def test_single_message_is_sent_at_once(exporter, loki):
    send, _ = exporter
    started = time.monotonic()
    send(LINE.format(1))
    wait_for(lambda: loki.lines())
    assert time.monotonic() - started < 1
    assert loki.lines() == ["mcad[549]: event 1"]


def test_backlog_is_batched_over_one_connection(exporter, loki):
    send, _ = exporter
    loki.delay = 0.2
    for number in range(200):
        send(LINE.format(number))
        time.sleep(0.001)
    wait_for(lambda: len(loki.lines()) == 200)
    assert loki.lines() == [f"mcad[549]: event {number}" for number in range(200)]
    assert len(loki.requests) < 20
    assert len({port for port, _, _ in loki.requests}) == 1


def test_long_message_is_not_cut_off(exporter, loki):
    send, _ = exporter
    send(LINE.format("x" * 4000))
    wait_for(lambda: loki.lines())
    assert loki.lines() == ["mcad[549]: event " + "x" * 4000]


def test_queued_messages_are_sent_on_shutdown(exporter, loki):
    send, stop = exporter
    loki.delay = 0.3
    for number in range(50):
        send(LINE.format(number))
    time.sleep(0.2)  # received, but mostly still waiting behind the first push
    stop()
    assert len(loki.lines()) == 50


def test_server_error_is_retried(exporter, loki):
    send, _ = exporter
    loki.statuses = [503, 429]
    send(LINE.format(1))
    wait_for(lambda: loki.lines())
    assert [status for _, status, _ in loki.requests] == [503, 429, 204]


def test_rejected_push_is_not_retried(exporter, loki):
    send, stop = exporter
    loki.statuses = [400]
    send(LINE.format(1))
    wait_for(lambda: loki.requests)
    stop()
    assert [status for _, status, _ in loki.requests] == [400]


def test_throughput(app, loki, capsys):
    """Parse and send a backlog of firewall flow lines."""
    main, _ = app
    flow = ('<13>Dec 17 01:40:57 UDM-Pro UDM-Pro [LOCAL_LAN-A-2147483647] DESCR="[LOCAL_LAN]Allow All Traffic" IN= '
            "OUT=br0 MAC= SRC=192.0.2.10 DST=192.0.2.20 LEN=353 TOS=00 PREC=0x00 TTL=64 ID=43155 DF PROTO=UDP "
            "SPT=44666 DPT=514 LEN=333 UID=0 GID=0 MARK=0x21960000")
    count = 5000
    inbox = queue.Queue()
    for _ in range(count):
        inbox.put((time.time_ns(), flow.encode()))
    done = threading.Event()
    done.set()
    started = time.perf_counter()
    main.forward(inbox, done)
    rate = count / (time.perf_counter() - started)
    with capsys.disabled():
        print(f"\nthroughput: {rate:.0f} flow messages per second")
    assert sum(len(s["values"]) for _, _, p in loki.requests for s in p["streams"]) == count
    assert rate > 500
