"""Writes a GeoIP city and an ASN database that cover only the made-up address blocks in synthetic.py.

usage: python make_databases.py DIRECTORY    (needs: pip install mmdb-writer netaddr)
"""
import os
import sys

import netaddr
from mmdb_writer import MMDBWriter

from synthetic import COUNTRIES

target = sys.argv[1]
os.makedirs(target, exist_ok=True)
city = MMDBWriter(ip_version=4, database_type="GeoLite2-City", languages=["en"], description={"en": "synthetic"})
asn = MMDBWriter(ip_version=4, database_type="GeoLite2-ASN", languages=["en"], description={"en": "synthetic"})
for code, name, continent, town, lat, lon, block, number, owner, _ in COUNTRIES:
    network = netaddr.IPSet([block + ".0.0/16"])
    city.insert_network(network, {
        "country": {"iso_code": code, "names": {"en": name}},
        "continent": {"code": continent, "names": {"en": continent}},
        "city": {"names": {"en": town}},
        "location": {"latitude": lat, "longitude": lon},
    })
    asn.insert_network(network, {"autonomous_system_number": number, "autonomous_system_organization": owner})
city.to_db_file(os.path.join(target, "geoip.mmdb"))
asn.to_db_file(os.path.join(target, "asn.mmdb"))
print("wrote", os.listdir(target))
