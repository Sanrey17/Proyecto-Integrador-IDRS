import os

INTERFACE = os.getenv("INTERFACE", "eth0")
PACKET_THRESHOLD = int(os.getenv("PACKET_THRESHOLD", 20))
TIME_WINDOW = int(os.getenv("TIME_WINDOW", 10))
PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", 10))
SYN_THRESHOLD = int(os.getenv("SYN_THRESHOLD", 50))
ICMP_THRESHOLD = int(os.getenv("ICMP_THRESHOLD", 30))
AUTO_BLOCK = os.getenv("AUTO_BLOCK", "true").lower() == "true"

API_URL = os.getenv("API_URL", "http://localhost:5000/api")
API_KEY = os.getenv("API_KEY", "sg-api-key-2026")

LOG_FILE = "/app/logs/ids.log"
BLOCKED_IPS_FILE = "/app/logs/blocked_ips.txt"
