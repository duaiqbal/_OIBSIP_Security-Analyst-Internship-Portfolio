# Task 1: Nmap Network Scan

## Objective

Discover the hosts on the lab network, find the open ports and services on the target VM, identify service versions and the operating system, and note the risk each open port brings.

## Lab environment and scope

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali)
- Target VM `192.168.56.20` (Ubuntu Server)
- Both machines are owned by the author, and scanning them is authorised. Nothing outside this subnet is scanned.

## Tools used

- Nmap (version: _to be filled from `nmap --version`_)
- `ss` (on the target, to cross-check the scan)

## Steps performed

Run all scans from the Analyst VM.

1. Host discovery. Lists which hosts in the subnet answer, without scanning ports.
   ```
   nmap -sn 192.168.56.0/24
   ```
2. TCP SYN scan. Finds open, closed and filtered TCP ports quickly.
   ```
   sudo nmap -sS 192.168.56.20
   ```
3. Service version detection. Asks each open port what software and version it runs.
   ```
   sudo nmap -sV 192.168.56.20
   ```
4. OS detection. Estimates the operating system from how the target answers probes.
   ```
   sudo nmap -O 192.168.56.20
   ```
5. Baseline scan with saved output. Stores the result in all formats for later comparison (Task 10).
   ```
   sudo nmap -sV -O -oA scans/baseline 192.168.56.20
   ```
6. Cross-check on the target. Lists the listening sockets so the scan can be compared with what the machine reports.
   ```
   ss -tulpn
   ```

## How the scans work

A SYN scan sends a SYN packet to each port and reads the reply:

- SYN/ACK back: the port is open.
- RST back: the port is closed.
- No reply: the port is filtered, usually by a firewall dropping the packet.

OS detection is a guess. Nmap compares the target's responses with a database of fingerprints and reports a match with an accuracy percentage.

## Results

_To be completed with the real output from the lab run._

| Port | Service | Version | Purpose | Risk |
| --- | --- | --- | --- | --- |
|  |  |  |  |  |

## Outcome

_To be completed with the real output from the lab run._

## Evidence files expected

- `nmap_scan_results.txt`
- `scans/baseline.xml`, `scans/baseline.nmap`, `scans/baseline.gnmap`
- `screenshots/` (see [screenshots/README.md](screenshots/README.md))

## Ethics

Scan only systems you own or have written permission to test. Scanning other systems without permission can break the law and can disrupt services. All scans here stay inside the lab subnet.

## References

- [Nmap Reference Guide](https://nmap.org/book/man.html)
