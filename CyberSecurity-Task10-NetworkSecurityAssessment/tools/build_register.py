"""Build a draft findings register from Nmap/Nikto output; diff Nmap scans."""
import argparse
import csv
import logging
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, fields

LOG = logging.getLogger("build_register")

NIKTO_COLUMNS = ("PENDING",)  # placeholder: set from a real Nikto CSV header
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


def parse_nikto_csv(path: str) -> list[dict]:
    """Return non-blank Nikto rows as raw dicts keyed by NIKTO_COLUMNS."""
    rows = []
    width = len(NIKTO_COLUMNS)
    # open() raises FileNotFoundError naming the path; left to propagate.
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        for row in reader:
            if not row:  # csv.reader yields [] for a blank line
                continue
            if len(row) != width:
                # line_num is the file line, so it stays correct even
                # when blank lines or quoted newlines come before it.
                raise ValueError(f"{path} line {reader.line_num}: expected "
                                 f"{width} columns, got {len(row)}")
            rows.append(dict(zip(NIKTO_COLUMNS, row)))
    return rows


def index_by_key(records: list[dict], side: str) -> dict[tuple, str]:
    """Map each (host, port, proto) key to its state; reject duplicates."""
    index = {}
    for rec in records:
        key = (rec["host"], rec["port"], rec["proto"])
        if key in index:
            raise ValueError(f"duplicate key {key} in {side} scan")
        index[key] = rec["state"]
    return index


def diff_scans(before: list[dict], after: list[dict]) -> list[dict]:
    """Return one before/after state entry per key, sorted by key."""
    # WHY: dict indexing gives O(n) lookups, so no nested loops are needed.
    old = index_by_key(before, "before")
    new = index_by_key(after, "after")
    return [
        dict(zip(DIFF_FIELDS, (*key, old.get(key, NOT_SCANNED),
                               new.get(key, NOT_SCANNED))))
        for key in sorted(old.keys() | new.keys())
    ]


def md_table(header: Sequence[str], rows: Iterable[Sequence]) -> str:
    """Return a Markdown table with one line per row."""
    def cell(value: object) -> str:
        """Escape a value so it stays inside one table cell."""
        text = str(value).replace("\r\n", "\n").replace("\r", "\n")
        return text.replace("|", "\\|").replace("\n", "<br>")

    def line(values: Sequence) -> str:
        """Join escaped cells into one Markdown table line."""
        return "| " + " | ".join(cell(v) for v in values) + " |"

    lines = [line(header), line(["---"] * len(header))]
    lines.extend(line(row) for row in rows)
    return "\n".join(lines) + "\n"


def write_register(findings: Sequence[Finding], out_csv: str,
                   out_md: str) -> None:
    """Write the findings register as CSV and as a Markdown table."""
    with open(out_csv, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FINDING_FIELDS)
        writer.writeheader()
        writer.writerows(asdict(f) for f in findings)
    rows = [[getattr(f, name) for name in FINDING_FIELDS] for f in findings]
    with open(out_md, "w", encoding="utf-8") as handle:
        handle.write(md_table(FINDING_FIELDS, rows))


def draft(id_: str, source: str, asset: str, title: str,
          evidence_file: str, observed: str) -> Finding:
    """Return a Finding with analysis fields left for the analyst."""
    return Finding(id_, source, asset, title, evidence_file, observed,
                   PENDING, PENDING, PENDING, "", "", REVIEW_STATUS)


def nmap_finding(rec: dict, nmap_path: str) -> Finding:
    """Return the draft Finding for one open-port PortRecord."""
    host, port, proto = rec["host"], rec["port"], rec["proto"]
    observed = "; ".join(f"{k}={rec[k]}"
                         for k in ("state", "service", "product", "version"))
    return draft(f"NMAP-{host}-{port}-{proto}", "nmap", f"{host}:{port}",
                 f"Open {proto}/{port} {rec['service']}".rstrip(),
                 nmap_path, observed)


def build_register(port_records: Iterable[dict],
                   nikto_rows: Iterable[dict], nmap_path: str,
                   nikto_path: str) -> list[Finding]:
    """Return draft Findings from open ports and Nikto rows, by id."""
    findings = [nmap_finding(rec, nmap_path) for rec in port_records
                if rec["state"] == "open"]
    rows = sorted(nikto_rows, key=lambda row: tuple(row.values()))
    findings.extend(
        draft(f"NIKTO-{n}", "nikto", PENDING, "Nikto result", nikto_path,
              "; ".join(row.values()))
        for n, row in enumerate(rows, start=1))
    return sorted(findings, key=lambda f: f.id)


def build_parser() -> argparse.ArgumentParser:
    """Return the argument parser for the register and diff commands."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--log-file", help="also write the log to FILE")
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register", help="build the draft register")
    for name in ("--nmap", "--nikto", "--out-csv", "--out-md"):
        reg.add_argument(name, required=True)
    dif = sub.add_parser("diff", help="diff two Nmap XML scans")
    dif.add_argument("--before", required=True)
    dif.add_argument("--after", required=True)
    dif.add_argument("--out-md", help="write the table here, not stdout")
    return parser


def run(args: argparse.Namespace) -> None:
    """Run the subcommand selected in args."""
    if args.command == "register":
        ports = parse_nmap_xml(args.nmap)  # Nmap first, then Nikto
        LOG.info("read %s", args.nmap)
        rows = parse_nikto_csv(args.nikto)
        LOG.info("read %s", args.nikto)
        findings = build_register(ports, rows, args.nmap, args.nikto)
        write_register(findings, args.out_csv, args.out_md)
        LOG.info("wrote %s and %s", args.out_csv, args.out_md)
        return
    before, after = parse_nmap_xml(args.before), parse_nmap_xml(args.after)
    LOG.info("read %s and %s", args.before, args.after)
    entries = diff_scans(before, after)
    table = md_table(DIFF_FIELDS, ([e[k] for k in DIFF_FIELDS]
                                   for e in entries))
    if args.out_md is None:
        print(table, end="")
        return
    with open(args.out_md, "w", encoding="utf-8") as handle:
        handle.write(table)
    LOG.info("wrote %s", args.out_md)


def main(argv: Sequence[str] | None = None) -> int:
    """Parse argv, run the command and return the exit status."""
    args = build_parser().parse_args(argv)  # usage errors exit 2
    # force=True replaces earlier handlers, so repeated calls in tests
    # neither duplicate output nor leak open log files.
    logging.basicConfig(level=logging.INFO, format="%(message)s",
                        stream=sys.stderr, force=True)
    try:
        if args.log_file:
            logging.getLogger().addHandler(
                logging.FileHandler(args.log_file, encoding="utf-8"))
        run(args)
    except (OSError, ValueError) as err:
        LOG.error("error: %s", err)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
