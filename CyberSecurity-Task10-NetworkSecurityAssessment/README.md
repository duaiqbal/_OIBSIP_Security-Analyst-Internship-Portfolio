# Task 10: Network Security Assessment

## Objective

Assess the lab network, harden the target with UFW, and re-assess to show what changed. The work runs in this order: assess before hardening, harden, re-assess.

## Scope and authorisation

- Two VMs on the host-only subnet `192.168.56.0/24`: Analyst VM `192.168.56.10` (Kali) and Target VM `192.168.56.20` (Ubuntu Server).
- Both are owned by the author, who authorises the testing.
- Assessment dates: _to be filled_

## Tools used

- Nmap
- Nikto
- Wireshark and tshark
- UFW
- The Python 3 tool in [tools/](tools/) (see [tools/README.md](tools/README.md))

## Methodology

1. **Network discovery and full port scan.** Save machine-readable output with `-oA` and a readable copy with `-oN`.
   ```
   sudo nmap -p- -sV -O -oA scans/baseline -oN nmap_results.txt 192.168.56.20
   ```
2. **Traffic capture** of at least 5 minutes, including HTTP, DNS and ARP traffic. Check the length with `capinfos`.
   ```
   sudo tshark -i <interface> -f "host 192.168.56.10 or host 192.168.56.20 or arp" -a duration:330 -w wireshark_capture.pcap
   capinfos wireshark_capture.pcap
   ```
3. **Web scan.** This reuses the Nikto output from [Task 7](../CyberSecurity-Task7-NiktoWebScan/). Copy the CSV to `scans/nikto.csv`.
4. **Findings register.** Build it from the Nmap and Nikto output. Then rate each finding with the matrix below and record the reasoning.
   ```
   python3 tools/build_register.py register --nmap scans/baseline.xml --nikto scans/nikto.csv --out-csv findings_register.csv --out-md findings_register.md
   ```
5. **Hardening.** Apply the firewall with the script from [Task 2](../CyberSecurity-Task2-UFWFirewall/).
6. **Re-scan and comparison.**
   ```
   sudo nmap -sV -oX scans/post_ufw.xml 192.168.56.20
   python3 tools/build_register.py diff --before scans/baseline.xml --after scans/post_ufw.xml --out-md before_after.md
   ```

## Risk rating method

Each finding is rated by likelihood and impact:

| Likelihood \ Impact | Low | Medium | High |
| --- | --- | --- | --- |
| Low | Info | Low | Medium |
| Medium | Low | Medium | High |
| High | Medium | High | Critical |

CVSS is used only where a specific CVE applies. When a check finds nothing, the result is recorded as "Not observed" together with the name of the check.

## Before and after

_To be completed with the real output from the lab run._

| Port | Before | After |
| --- | --- | --- |
|  |  |  |

## Findings summary

_To be completed with the real output from the lab run._

| ID | Title | Severity | Remediation |
| --- | --- | --- | --- |
|  |  |  |  |

## Executive summary

_To be completed with the real output from the lab run._ It should state what was tested, the top three risks, and what to fix first.

## Remediation roadmap

_To be completed with the real output from the lab run._

## Outcome

_To be completed with the real output from the lab run._

## Evidence files expected

- `nmap_results.txt`
- `wireshark_capture.pcap`
- `findings_register.csv`
- `before_after.md`
- `screenshots/` (see [screenshots/README.md](screenshots/README.md))

## Limitations

- Scans are a snapshot taken at one point in time.
- Nikto is signature-based and the scan is unauthenticated.
- OS detection is an estimate.
- The lab is small, so the results do not describe a production network.

## References

- [NIST SP 800-115, Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
