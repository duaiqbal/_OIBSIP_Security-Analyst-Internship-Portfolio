# build_register.py

Builds a draft findings register from an Nmap XML file and a Nikto CSV file, and diffs two Nmap XML scans (before and after UFW). Python 3 standard library only.

## Scope

Lab use only, on the host-only network 192.168.56.0/24. The tool reads and writes local files. It makes no network connections and runs no scans. You run Nmap and Nikto yourself and pass the output files in.

Run every command below from the `CyberSecurity-Task10-NetworkSecurityAssessment` folder.

## Producing the input files

Nmap XML (pick the scan options you need; `-sV` fills the service, product and version fields):

```sh
nmap -sV -oX scans/baseline.xml 192.168.56.20
# after applying the UFW rules:
nmap -sV -oX scans/post_ufw.xml 192.168.56.20
```

Nikto CSV:

```sh
nikto -h http://192.168.56.20 -Format csv -o scans/nikto.csv
```

Confirm the output option names and the CSV format with `nikto -Help` on your Nikto version before relying on this command.

## Usage

### register

```sh
python3 tools/build_register.py register \
  --nmap scans/baseline.xml \
  --nikto scans/nikto.csv \
  --out-csv register.csv \
  --out-md register.md
```

All four options are required. Each open port in the Nmap file becomes one `NMAP-<host>-<port>-<proto>` finding, and each Nikto row becomes one `NIKTO-<n>` finding. Severity, likelihood and impact are written as `Pending`, rationale and remediation are left empty, and status is `Needs analyst review`.

Note: `parse_nikto_csv` is implemented, but it expects exactly one column per row until the real Nikto header is confirmed. A real multi-column Nikto CSV is therefore rejected with a column-count error and exit status 1. See "Nikto column placeholder" below.

### diff

```sh
python3 tools/build_register.py diff \
  --before scans/baseline.xml \
  --after scans/post_ufw.xml \
  --out-md diff.md
```

Without `--out-md` the Markdown table is printed to stdout. The table has the columns `host`, `port`, `proto`, `before_state` and `after_state`, sorted by host, port and proto. A port that appears in only one scan shows `not scanned` on the other side.

### Logging

Progress and errors go to stderr. To also write them to a file, put `--log-file` before the subcommand:

```sh
python3 tools/build_register.py --log-file tools/build_register.log diff \
  --before scans/baseline.xml --after scans/post_ufw.xml
```

`tools/build_register.log` is listed in `.gitignore`.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Input or output error (missing file, malformed XML, wrong column count, unwritable output). The file and the reason are printed to stderr. |
| 2 | Usage error (missing or unknown option), reported by argparse. |

## Assigning severity

The tool does not rate findings. The analyst opens `register.csv`, replaces `Pending` in the `likelihood` and `impact` columns with `Low`, `Medium` or `High` (case-sensitive), and sets `severity` from this matrix. The same table is in `RISK_MATRIX` and the `severity(likelihood, impact)` function.

| Likelihood \ Impact | Low | Medium | High |
|---------------------|-----|--------|------|
| Low | Info | Low | Medium |
| Medium | Low | Medium | High |
| High | Medium | High | Critical |

Fill in `rationale` and `remediation` at the same time, then update `status`. The tool does not rebuild `register.md` from the edited CSV, so update the Markdown copy or the report by hand.

## Nikto column placeholder

`NIKTO_COLUMNS` in `build_register.py` is set to `("PENDING_OI_A",)`. This is a placeholder until a real Nikto CSV header is confirmed (open item OI-A). Until then, Nikto findings use `Pending` as the asset, and the Nikto sample files in `tests/samples/` have one column and must be regenerated once the real header is known.

## Tests

```sh
python3 -m unittest discover -s tools/tests
```

The tests use only the hand-made files in `tools/tests/samples/` (see `tools/tests/samples/README.md`). None of them are real scan output.
