"""Build a draft findings register from Nmap XML and Nikto CSV.

Also diffs pre- and post-UFW Nmap scans. Stdlib only; local files only.
"""
import logging
import xml.etree.ElementTree as ET
from dataclasses import dataclass, fields

LOG = logging.getLogger("build_register")

NIKTO_COLUMNS = ("PENDING_OI_A",)  # placeholder until OI-A (D2)
LEVELS = ("Low", "Medium", "High")
SEVERITY_ORDER = ("Info", "Low", "Medium", "High", "Critical")
# Row table: all 9 values visible, no formula to get wrong.
RISK_MATRIX = {
    "Low": ("Info", "Low", "Medium"),
    "Medium": ("Low", "Medium", "High"),
    "High": ("Medium", "High", "Critical"),
}
PENDING = "Pending"
REVIEW_STATUS = "Needs analyst review"
NOT_SCANNED = "not scanned"
DIFF_FIELDS = ("host", "port", "proto", "before_state", "after_state")


@dataclass(frozen=True)
class Finding:
    """One register row; field order is the CSV/Markdown column order."""
    id: str
    source: str
    asset: str
    title: str
    evidence_file: str
    observed: str
    severity: str
    likelihood: str
    impact: str
    rationale: str
    remediation: str
    status: str


# Derived from the dataclass so the column order cannot drift from it.
FINDING_FIELDS = tuple(f.name for f in fields(Finding))


def severity(likelihood: str, impact: str) -> str:
    """Return the risk matrix severity for a likelihood and an impact."""
    for name, value in (("likelihood", likelihood), ("impact", impact)):
        if value not in LEVELS:
            raise ValueError(f"invalid {name} {value!r}; expected {LEVELS}")
    return RISK_MATRIX[likelihood][LEVELS.index(impact)]


def port_record(host: str, port_el: ET.Element, path: str) -> dict:
    """Build one PortRecord from a <port> element."""
    portid = port_el.get("portid")
    state_el = port_el.find("state")
    # Checked up front so bad input is a ValueError, never a
    # TypeError or AttributeError from deeper in the function.
    if portid is None:
        raise ValueError(f"{path}: host {host}: port without portid")
    if not portid.isdigit():
        raise ValueError(f"{path}: host {host}: bad portid {portid!r}")
    if state_el is None:
        raise ValueError(f"{path}: host {host}: port {portid} no <state>")
    service_el = port_el.find("service")
    service = service_el.attrib if service_el is not None else {}
    return {
        "host": host,
        "port": int(portid),
        "proto": port_el.get("protocol", ""),
        "state": state_el.get("state", ""),
        "service": service.get("name", ""),
        "product": service.get("product", ""),
        "version": service.get("version", ""),
    }


def parse_nmap_xml(path: str) -> list[dict]:
    """Return PortRecords from an Nmap XML file, sorted by key."""
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as err:
        raise ValueError(f"{path}: malformed XML: {err}") from err
    if root.tag != "nmaprun":
        raise ValueError(f"{path}: root is {root.tag!r}, expected 'nmaprun'")
    records = []
    for host_el in root.findall("host"):
        addr_el = host_el.find("address[@addrtype='ipv4']")
        if addr_el is None or not addr_el.get("addr"):
            raise ValueError(f"{path}: host without an IPv4 address")
        host = addr_el.get("addr")
        for port_el in host_el.findall("ports/port"):
            records.append(port_record(host, port_el, path))
    return sorted(records, key=lambda r: (r["host"], r["port"], r["proto"]))
