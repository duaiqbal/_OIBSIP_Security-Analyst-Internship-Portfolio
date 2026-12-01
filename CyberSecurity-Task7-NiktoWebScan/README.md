# Task 7: Nikto Web Server Scan

## Objective

Scan the target's web server with Nikto, check each finding by hand, rate its severity, and propose a fix.

## Lab environment

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali), where the scans run
- Target VM `192.168.56.20` (Ubuntu Server), running Apache on ports 80 and 443 with a self-signed certificate
- Both machines are owned by the author, and scanning them is authorised.

## Tools used

- Nikto
- curl
- openssl

## Steps performed

Run from the Analyst VM.

1. Record the Nikto version.
   ```
   nikto -Version
   ```
2. Scan HTTP and save a text report.
   ```
   nikto -h http://192.168.56.20 -o nikto_scan_results.txt -Format txt
   ```
3. Scan HTTPS and save a text report.
   ```
   nikto -h https://192.168.56.20 -ssl -o nikto_ssl_results.txt -Format txt
   ```
4. Scan HTTP again and save CSV, which the Task 10 tool reads. Confirm the format names with `nikto -Help`.
   ```
   nikto -h http://192.168.56.20 -Format csv -o nikto_scan_results.csv
   ```
5. Check headers by hand.
   ```
   curl -I http://192.168.56.20
   ```
6. Check the certificate.
   ```
   openssl s_client -connect 192.168.56.20:443 </dev/null
   ```

## Classifying findings

Each Nikto item is placed in one class:

- Vulnerability: a flaw that can be exploited.
- Misconfiguration: a setting that weakens security, such as a missing header.
- Informational: a fact about the server with no direct risk.
- Likely false positive: a signature match that manual checking does not confirm.

Every item is verified (for example with `curl`) before it is rated.

## Severity method

Nikto gives no severity. Severity is assigned by the analyst from likelihood and impact:

| Likelihood \ Impact | Low | Medium | High |
| --- | --- | --- | --- |
| Low | Info | Low | Medium |
| Medium | Low | Medium | High |
| High | Medium | High | Critical |

## Findings

_To be completed with the real output from the lab run._

| ID | Nikto item | Class | Verified with | Likelihood | Impact | Severity | Remediation |
| --- | --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |  |

## SSL/TLS

_To be completed with the real output from the lab run._

| Item | Value |
| --- | --- |
| Subject |  |
| Issuer |  |
| Validity |  |
| Self-signed |  |
| Protocol |  |
| Cipher |  |

## Nikto vs Nmap

Nmap works at the network layer: it finds hosts, open ports and services. Nikto works at the application layer: it requests known files and paths and checks for misconfigurations on a web server. Nmap tells you a web server exists; Nikto tells you what is wrong with it.

## Limitations

- Detection is signature-based, so unknown flaws are missed.
- The scan is unauthenticated and cannot see pages behind a login.
- Some results are false positives.
- Business-logic flaws are not found.

## Outcome

_To be completed with the real output from the lab run._

## Evidence files expected

- `nikto_scan_results.txt`
- `nikto_ssl_results.txt`
- `nikto_scan_results.csv`
- `screenshots/` (see [screenshots/README.md](screenshots/README.md))

## References

- [Nikto](https://github.com/sullo/nikto)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
