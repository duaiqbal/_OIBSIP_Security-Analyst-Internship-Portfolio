# OIBSIP Security Analyst Internship Portfolio

Scripts and tooling from a security analyst internship: a UFW firewall configuration script and a Python tool for building a findings register and comparing Nmap scans.

## Lab scope

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali)
- Target VM `192.168.56.20` (Ubuntu Server)
- All testing is done only on machines the author owns.

## Contents

| Folder | What it holds |
| --- | --- |
| [CyberSecurity-Task2-UFWFirewall](CyberSecurity-Task2-UFWFirewall/) | `ufw_configuration.sh`: dry run by default; `sudo ./ufw_configuration.sh --apply` applies the rules |
| [CyberSecurity-Task10-NetworkSecurityAssessment/tools](CyberSecurity-Task10-NetworkSecurityAssessment/tools/) | `build_register.py`: findings register from Nmap/Nikto output and a pre/post-UFW port diff. See [tools/README.md](CyberSecurity-Task10-NetworkSecurityAssessment/tools/README.md) |

## Running the tests

From the `CyberSecurity-Task10-NetworkSecurityAssessment` folder:

```
python3 -m unittest discover -s tools/tests
```

## Ethics

Scanning systems without the owner's permission is illegal. Nothing in this repository targets anything outside the lab subnet.
