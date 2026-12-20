"""Invented data shared by the scripts that fill the screenshot stack.

Nothing here comes from a real network: names are made up, private addresses are in 10.0.0.0/8, MAC addresses are in the
documentation range 00:00:5e:00:53:xx, and every "provider" and "network owner" is fictional. The public address blocks
only exist to be given a made-up country and owner by make_databases.py.
"""
import random

# code, country, continent, city, latitude, longitude, address block (first two octets), AS number, owner, weight as a source of blocked traffic
COUNTRIES = [
    ("US", "United States", "NA", "Ashburn", 39.04, -77.49, "45.10", 64496, "Example Cloud Inc", 22),
    ("CN", "China", "AS", "Beijing", 39.90, 116.40, "45.11", 64497, "Example Telecom Co", 18),
    ("RU", "Russia", "EU", "Moscow", 55.75, 37.62, "45.12", 64498, "Sample Hosting Ltd", 12),
    ("NL", "Netherlands", "EU", "Amsterdam", 52.37, 4.90, "45.13", 64499, "Demo Servers BV", 10),
    ("DE", "Germany", "EU", "Frankfurt", 50.11, 8.68, "45.14", 64500, "Example Hosting GmbH", 8),
    ("BR", "Brazil", "SA", "Sao Paulo", -23.55, -46.63, "45.15", 64501, "Sample Net Ltda", 6),
    ("IN", "India", "AS", "Mumbai", 19.08, 72.88, "45.16", 64502, "Demo Broadband Pvt", 6),
    ("GB", "United Kingdom", "EU", "London", 51.51, -0.13, "45.17", 64503, "Example Networks plc", 5),
    ("FR", "France", "EU", "Paris", 48.86, 2.35, "45.18", 64504, "Sample Cloud SAS", 4),
    ("SG", "Singapore", "AS", "Singapore", 1.35, 103.82, "45.19", 64505, "Demo Hosting Pte", 4),
    ("JP", "Japan", "AS", "Tokyo", 35.68, 139.69, "45.20", 64506, "Example Online KK", 3),
    ("KR", "South Korea", "AS", "Seoul", 37.57, 126.98, "45.21", 64507, "Sample Telecom Corp", 3),
    ("UA", "Ukraine", "EU", "Kyiv", 50.45, 30.52, "45.22", 64508, "Demo Net LLC", 3),
    ("VN", "Vietnam", "AS", "Hanoi", 21.03, 105.85, "45.23", 64509, "Example Data JSC", 2),
    ("ID", "Indonesia", "AS", "Jakarta", -6.21, 106.85, "45.24", 64510, "Sample Link PT", 2),
    ("TR", "Turkiye", "AS", "Istanbul", 41.01, 28.98, "45.25", 64511, "Demo Iletisim AS", 2),
    ("AU", "Australia", "OC", "Sydney", -33.87, 151.21, "45.26", 65536, "Example Pacific Pty", 2),
    ("CA", "Canada", "NA", "Toronto", 43.65, -79.38, "45.27", 65537, "Sample North Inc", 2),
    ("ZA", "South Africa", "AF", "Johannesburg", -26.20, 28.05, "45.28", 65538, "Demo Africa Pty", 1),
    ("MX", "Mexico", "NA", "Mexico City", 19.43, -99.13, "45.29", 65539, "Example Mexico SA", 1),
]
SOURCE_WEIGHTS = [c[9] for c in COUNTRIES]
# where the household's own traffic goes: mostly nearby, a few far away
DESTINATION_WEIGHTS = [60 if c[0] == "US" else 10 if c[0] in ("NL", "DE", "GB") else 3 if c[0] in ("CA", "FR", "JP", "SG", "AU") else 1 for c in COUNTRIES]

NETWORKS = [  # name, vlan, subnet number, guest
    ("Management", 1, 0, False), ("Home", 10, 10, False), ("Servers", 20, 20, False),
    ("IoT", 30, 30, False), ("Guest", 40, 40, True),
]
WANS = [  # name, network group, interface, balancing mode, weight, failover priority, speed in Mbps
    ("Fiber ISP", "WAN", "eth9", "weighted", 50, 1, 1000),
    ("Cable ISP", "WAN2", "eth8", "weighted", 50, 2, 1000),
    ("5G Backup", "WAN3", "gre1", "failover-only", 50, 3, 300),
]
SSIDS = [("Example Home", "Home"), ("Example IoT", "IoT"), ("Example Guest", "Guest")]

CLIENT_NAMES = [
    "Studio Laptop", "Office Desktop", "Kitchen Tablet", "Living Room TV", "Bedroom TV", "Thermostat", "Doorbell", "Garage Camera",
    "Porch Camera", "Hallway Speaker", "Kitchen Speaker", "Robot Vacuum", "Washing Machine", "Printer", "Phone A", "Phone B", "Phone C",
    "Tablet A", "Laptop B", "Laptop C", "Game Console", "Streaming Box", "Smart Plug 1", "Smart Plug 2", "Smart Plug 3", "Smart Bulb 1",
    "Smart Bulb 2", "Smart Bulb 3", "Weather Station", "Garden Sensor", "E-Reader", "Fitness Watch", "Guest Phone 1", "Guest Phone 2",
    "Guest Laptop", "Sprinkler Controller", "Air Purifier", "Baby Monitor",
]
WIRED_NAMES = ["Server 1", "Server 2", "Server 3", "NAS", "Media Server", "Desktop Dock", "Access Point Uplink", "Backup Target",
               "Lab Switch", "Home Automation Hub", "Cluster Node 1", "Cluster Node 2", "Cluster Node 3", "Print Server"]
DEVICES = {"gateway": "Gateway", "switches": ["Core Switch", "Office Switch"],
           "aps": ["Living Room AP", "Office AP", "Garage AP", "Upstairs AP"]}
RULES = ["Web Server", "Game Server", "Remote Desktop", "SSH Jump Host"]


def mac(n):
    return "00:00:5e:00:53:%02x" % n


def public_address(rng, weights, few=False):
    """A made-up public address inside the block of a country picked by weight.

    few=True draws from a small pool per country, so the same sources come back, as scanners do."""
    country = rng.choices(COUNTRIES, weights)[0]
    if few:
        return "%s.%d.%d" % (country[6], rng.randint(0, 3), rng.randint(1, 20)), country
    return "%s.%d.%d" % (country[6], rng.randint(0, 255), rng.randint(1, 254)), country


def private_address(rng, subnet=None):
    return "10.%d.%d.%d" % (subnet if subnet is not None else rng.choice([10, 20, 30]), rng.randint(0, 3), rng.randint(2, 250))
