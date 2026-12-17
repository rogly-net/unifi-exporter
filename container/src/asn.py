"""Which network owns an address, from MaxMind's free GeoLite2 ASN database."""
import functools
import ipaddress
import os
import tarfile

import geoip2.database
import geoip2.errors
import requests

from src.core import Core

EDITION = "GeoLite2-ASN"
URL = f"https://download.maxmind.com/geoip/databases/{EDITION}/download?suffix=tar.gz"
DATABASE = "database/asn.mmdb"
HASH = "database/asn.sha256"


@functools.lru_cache(maxsize=1)
def _open(path: str, modified: float):
    return geoip2.database.Reader(path)


@functools.lru_cache(maxsize=20000)
def _lookup(ip: str, modified: float):
    try:
        found = _open(DATABASE, modified).asn(ip)
    except geoip2.errors.AddressNotFoundError:
        return None
    return found.autonomous_system_number, found.autonomous_system_organization


def lookup(ip: str):
    """(number, organization) of the network that owns a public address, or None."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        return _lookup(ip, os.path.getmtime(DATABASE))
    except (ValueError, OSError):  # not an address, or no database yet
        return None
    except Exception as e:
        Core().logger("error", "asn", "lookup", f"ASN lookup failed for {ip}: {e}")
        return None


def update() -> bool:
    """
    Downloads the database when MaxMind has a newer one. A failure is logged and
    the exporter carries on without network owners.
    """
    account, key = os.getenv("GEOIP_ACCOUNT_ID"), os.getenv("GEOIP_LICENSE_KEY")
    if not (account and key):
        return False
    try:
        os.makedirs("database", exist_ok=True)
        remote = requests.get(f"{URL}.sha256", auth=(account, key), timeout=30)
        remote.raise_for_status()
        current = open(HASH).read().strip() if os.path.exists(HASH) and os.path.exists(DATABASE) else None
        if current == remote.text.strip():
            Core().logger("informational", "asn", "update", "ASN database is up to date.")
            return True

        Core().logger("informational", "asn", "update", "Downloading the ASN database...")
        archive = "database/asn.tar.gz"
        with requests.get(URL, auth=(account, key), stream=True, timeout=60) as response:
            response.raise_for_status()
            with open(archive, "wb") as file:
                for chunk in response.iter_content(chunk_size=8192):
                    file.write(chunk)
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar.getmembers():
                if member.name.endswith(".mmdb"):
                    member.name = "asn.mmdb.new"
                    tar.extract(member, path="./database", filter="data")
                    os.replace("database/asn.mmdb.new", DATABASE)
                    break
        os.remove(archive)
        with open(HASH, "w") as file:
            file.write(remote.text.strip())
        Core().logger("informational", "asn", "update", "ASN database installed.")
        return True
    except Exception as e:
        Core().logger("error", "asn", "update", f"Could not update the ASN database: {e}")
        return False
