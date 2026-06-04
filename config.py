import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


# Detection thresholds
PORT_SCAN_THRESHOLD = 40
PORT_SCAN_WINDOW = 3
SYN_FLOOD_THRESHOLD = 100
SYN_FLOOD_WINDOW = 3
BRUTE_FORCE_THRESHOLD = 300
BRUTE_FORCE_WINDOW = 3
BRUTE_FORCE_COOLDOWN = 30
TRAFFIC_ANOMALY_MULTIPLIER = 25
TRAFFIC_ANOMALY_COOLDOWN = 60
TRAFFIC_ANOMALY_MIN_BYTE_RATE = 50000  # only trigger if current rate > 50 KB/s

# Connection tracking
CONNECTION_CLEANUP_INTERVAL = 60

# Capture
CAPTURE_INTERFACE = os.environ.get("CYPHER_CAPTURE_INTERFACE") or None
SNAPLEN = 65536
PROMISC = True
CAPTURE_TIMEOUT = 1

# Database
DATABASE_PATH = os.environ.get(
    "CYPHER_DATABASE_PATH",
    os.path.join(BASE_DIR, "data", "netshield.db"),
)

# Web
SECRET_KEY = os.environ.get("CYPHER_SECRET_KEY", "dev-only-change-me")
HOST = os.environ.get("CYPHER_HOST", "127.0.0.1")
PORT = _env_int("CYPHER_PORT", 5000)
DEBUG = _env_bool("CYPHER_DEBUG", False)
