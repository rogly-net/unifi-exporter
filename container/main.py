# Import necessary modules
import signal
import socket
import os
import re
import time
import queue
import threading

# Import custom modules
from src import asn, metrics
from src.core import Core as core
from src.core import LokiExporter as loki
from src.core import GeoIP as geoip
from src.core import resolver
from src.cef import Cef as cef
from src.syslog import Syslog as syslog

# Read the banner from the file
with open("src/banner.txt", "r") as banner_file:
    banner = banner_file.read()

# Config Banner
banner_config = rf"""
------------------------------------------------------------------------------
    Timezone: {os.getenv('TZ')}
    Log Level: {os.getenv('LOG_LEVEL')}
    Loki Endpoint: {os.getenv('LOKI_URL')}
    Syslog Port: {os.getenv('PORT')}
    Start Time: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime())}
------------------------------------------------------------------------------
"""

# Set list of required environment variables
required_env_vars = [
    "LOG_LEVEL",
    "TZ",
    "LOKI_URL"
]

# Initialize success and failure counts
success_count = 0
failure_count = 0
sent_count = 0
send_failed_count = 0
dropped_count = 0
cached_ip = None

MAX_QUEUE = 20000  # messages held while Loki is slow or down; further ones are dropped and counted
MAX_BATCH = 500  # most records in one push
stop = threading.Event()

def counter():
    """
    Logs, once a minute, what happened to the messages received since the last report.
    """
    global success_count, failure_count, sent_count, send_failed_count, dropped_count
    while not stop.wait(60):
        core().logger("informational", "main", "counter",
                      f"Parsed {success_count} logs ({failure_count} parse failures). Sent {sent_count} to Loki, "
                      f"failed to send {send_failed_count}, dropped {dropped_count}.")
        success_count = failure_count = sent_count = send_failed_count = dropped_count = 0

def evaluate(message):
    """
    Evaluates an incoming log message to determine its format (syslog or CEF),
    processes it using the appropriate parser, and updates the success or failure counters.

    Args:
        message (str): The incoming log message to be evaluated and parsed.

    Behavior:
        - Cleans the message by removing null bytes and non-printable characters.
        - Identifies the message format (syslog or CEF) based on specific headers.
        - Parses the message using the corresponding parser.
        - Updates success_count or failure_count based on the parsing result.
        - Logs errors for unknown message formats or parsing failures.
    """
    global success_count, failure_count, cached_ip

    core().logger("debug", "main", "evaluate", f"Received message for evaluation: {message}")

    # Tabs and line breaks separate words, so they become spaces
    message = re.sub(r"[\t\r\n]+", " ", message)

    # Strip null bytes and other non-printables to clean the input
    message = re.sub(r"[\x00-\x1F\x7F]", "", message).strip()
    core().logger("debug", "main", "evaluate", f"Cleaned message: {message}")

    # Identify syslog priority header e.g. "<34>"
    syslog_header = re.search(r"^<\d+>", message)

    # Identify Common Event Format header e.g. "CEF:0|", which may follow a priority,
    # time and host name. Checked first, so a CEF message with a priority is not read as syslog.
    cef_header = re.match(r"(?:<\d+>)?[^|=]{0,120}?CEF:\d+\|", message)

    if syslog_header and not cef_header:
        core().logger("debug", "main", "evaluate", "Message identified as syslog format")
        # Parse as syslog, increment corresponding counter
        kind = "firewall" if ' DESCR="' in message else "syslog"
        cached_ip, result = syslog().parse(message, cached_ip)
        metrics.MESSAGES.labels(kind, "parsed" if result else "failed").inc()
        if result is True:
            success_count += 1
            core().logger("debug", "main", "evaluate", "Syslog message parsed successfully.")
        
        elif result is False:
            failure_count += 1
            core().logger("error", "main", "evaluate", "Syslog message parsing failed.")
            core().logger("error", "main", "evaluate", f"Message: {message}")

    elif cef_header:
        core().logger("debug", "main", "evaluate", "Message identified as CEF format.")
        # Parse as CEF, increment corresponding counter
        cached_ip, result = cef().parse(message, cached_ip)
        metrics.MESSAGES.labels("cef", "parsed" if result else "failed").inc()
        if result is True:
            success_count += 1
            core().logger("debug", "main", "evaluate", "CEF message parsed successfully.")
        elif result is False:
            failure_count += 1
            core().logger("error", "main", "evaluate", "CEF message parsing failed.")
            core().logger("error", "main", "evaluate", f"Message: {message}")

    else:
        # Skip empty messages silently
        if not message:
            core().logger("debug", "main", "evaluate", "Empty message received, skipping.")
            return
        
        # Log unknown formats for investigation
        metrics.MESSAGES.labels("unknown", "failed").inc()
        core().logger("error", "main", "evaluate", f"Unknown message type: {message}")

def receive(sock, inbox):
    """
    Reads datagrams and queues them. Does nothing else, so the socket is emptied
    even while earlier messages are still being sent.
    """
    global dropped_count
    sock.settimeout(1)  # wake up to check for shutdown
    while not stop.is_set():
        try:
            data, _ = sock.recvfrom(65535)  # the largest possible datagram, so nothing is cut off
        except socket.timeout:
            continue
        if not data or data == b"\x00":  # the container health check sends a null byte
            continue
        metrics.LAST_MESSAGE.set_to_current_time()
        try:
            inbox.put_nowait((time.time_ns(), data))
        except queue.Full:
            dropped_count += 1
            metrics.DROPPED.inc()

def forward(inbox, done):
    """
    Parses queued messages and pushes them to Loki.

    A message is sent as soon as it arrives. There is no timer: a batch is only
    whatever piled up while the previous push was in progress.
    """
    global failure_count, sent_count, send_failed_count
    exporter = loki()
    while True:
        try:
            batch = [inbox.get(timeout=0.2)]
        except queue.Empty:
            if done.is_set():
                return
            continue
        while len(batch) < MAX_BATCH:
            try:
                batch.append(inbox.get_nowait())
            except queue.Empty:
                break

        resolver.new_batch()
        for received_ns, data in batch:
            loki.received_ns = received_ns
            message = data.decode("utf-8", errors="replace").strip()
            try:
                evaluate(message)
            except Exception as e:
                failure_count += 1
                metrics.MESSAGES.labels("unknown", "failed").inc()
                core().logger("error", "main", "forward", f"Error evaluating message: {e}")
                core().logger("error", "main", "forward", f"Message: {message}")

        sent, failed = exporter.flush()
        sent_count += sent
        send_failed_count += failed

def run_forwarder(inbox, done):
    """
    forward(), stopping the whole app if it dies, so that it gets restarted
    instead of receiving messages that are never sent.
    """
    try:
        forward(inbox, done)
    finally:
        if not done.is_set():
            core().logger("critical", "main", "forward", "The forwarder stopped; shutting down.")
            stop.set()

def serve(sock):
    """
    Runs until asked to stop, then sends what is still queued.
    """
    inbox = queue.Queue(MAX_QUEUE)
    metrics.QUEUE.set_function(inbox.qsize)
    done = threading.Event()
    sender = threading.Thread(target=run_forwarder, args=(inbox, done), name="Forwarder", daemon=True)
    sender.start()
    try:
        receive(sock, inbox)
    finally:
        done.set()
        sender.join(timeout=20)

def database_update():
    """
    Periodically checks if the GeoIP database is up to date and updates it if necessary.
    This process runs in a loop, sleeping for 12 hours between checks, and stops when the application is terminated.
    """
    geo = geoip()
    core().logger("debug", "main", "database_update", "Starting GeoIP database update thread.")
    asn.update()
    while not stop.wait(3600 * 12):  # every 12 hours
        core().logger("informational", "main", "database_update", "Checking if GeoIP database is up to date...")
        geo.update()
        asn.update()

def main():
    """
    Main function to initialize and run the syslog server application.
    
    This function performs the following tasks:
        1. Registers a SIGTERM handler for graceful shutdown.
        2. Prints the application banner.
        3. Validates the presence of required environment variables.
        4. Starts a background thread to periodically update the GeoIP database.
        5. Sets up a UDP socket to listen for incoming syslog messages.
        6. Logs received syslog messages and sends them to a parser for evaluation.
        7. Periodically checks for a stop flag to allow for controlled termination.
        8. Handles application shutdown gracefully, including user interruptions.
    
    The syslog server listens on a configurable port (default: 5514) and processes
    incoming messages in real-time. It also maintains a counter thread for additional
    functionality.
    
    Note:
        - The application relies on environment variables for configuration.
        - The GeoIP database update and message parsing are handled in separate threads.
        - The server uses a timeout mechanism to periodically check for termination signals.
    
    Raises:
        SystemExit: If required environment variables are missing.
    """
    signal.signal(signal.SIGTERM, lambda signum, frame: stop.set())
    
    # Print the Banner
    core().logger("debug", "main", "main", "Printing application banner.")
    print(banner, banner_config)

    # Check for required environment variables
    core().logger("informational", "main", "main", "Checking environment variables...")
    if core().environment(required_env_vars) == False:
        core().logger("critical", "main", "main", "Missing required environment variables.")
        exit(1)
    else:
        core().logger("informational", "main", "main", "All required environment variables are set.")

    # Start a thread for periodic GeoIP database checks
    if os.getenv("GEOIP_ACCOUNT_ID") and os.getenv("GEOIP_LICENSE_KEY"):
        core().logger("debug", "main", "main", "Starting GeoIP database update thread.")
        geoip_thread = threading.Thread(target=database_update, daemon=True)
        geoip_thread.start()

    metrics_port = int(os.getenv("METRICS_PORT", "9090"))
    if metrics_port:  # 0 turns the endpoint off
        metrics.serve(metrics_port)
        core().logger("informational", "main", "main", f"Serving metrics on port {metrics_port}")

    # Set up a UDP socket to listen for syslog messages
    host = "0.0.0.0"
    port = int(os.getenv("PORT", "5514"))  # Default port is 5514
    core().logger("informational", "main", "main", "Starting syslog server...")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)  # capped by the host's rmem_max
        sock.bind((host, port))
        core().logger("informational", "main", "main", f"Listening on {host}:{port}")
        counter_thread = threading.Thread(target=counter, daemon=True)
        counter_thread.start()
        try:
            serve(sock)
        except KeyboardInterrupt:
            core().logger("critical", "main", "main", "Application interrupted by user.")
        finally:
            core().logger("critical", "main", "main", "Shutting down syslog server...")

if __name__ == "__main__":
    main()