# OIBSIP Security Analyst Internship Portfolio

Scripts and tooling from a security analyst internship: a UFW firewall configuration script and a Python tool for building a findings register and comparing Nmap scans.

## Lab scope

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali)
- Target VM `192.168.56.20` (Ubuntu Server)
- All testing is done only on machines the author owns.

## Contents

| Task | Title | Folder | Description |
| --- | --- | --- | --- |
| 1 | Nmap Network Scan | [CyberSecurity-Task1-NmapNetworkScan](CyberSecurity-Task1-NmapNetworkScan/) | Host discovery, port, service and OS scans of the target VM |
| 2 | UFW Firewall | [CyberSecurity-Task2-UFWFirewall](CyberSecurity-Task2-UFWFirewall/) | `ufw_configuration.sh`: dry run by default; `sudo ./ufw_configuration.sh --apply` applies the rules |
| 7 | Nikto Web Scan | [CyberSecurity-Task7-NiktoWebScan](CyberSecurity-Task7-NiktoWebScan/) | Nikto scan of the web server, with verified and rated findings |
| 8 | Wireshark Traffic Analysis | [CyberSecurity-Task8-WiresharkTrafficAnalysis](CyberSecurity-Task8-WiresharkTrafficAnalysis/) | Packet capture and analysis of HTTP, DNS, ARP and the TCP handshake |
| 10 | Network Security Assessment | [CyberSecurity-Task10-NetworkSecurityAssessment](CyberSecurity-Task10-NetworkSecurityAssessment/) | Assess, harden and re-assess the lab. `build_register.py` in [tools/](CyberSecurity-Task10-NetworkSecurityAssessment/tools/) builds the findings register and a pre/post-UFW port diff. See [tools/README.md](CyberSecurity-Task10-NetworkSecurityAssessment/tools/README.md) |

## Running the tests

From the `CyberSecurity-Task10-NetworkSecurityAssessment` folder:

```
python3 -m unittest discover -s tools/tests
```

## Ethics

Scanning systems without the owner's permission is illegal. Nothing in this repository targets anything outside the lab subnet.
