# Screenshots checklist

Take one screenshot per command, with the command visible above its output.

- [ ] `nmap -sn 192.168.56.0/24`
- [ ] `sudo nmap -sS 192.168.56.20`
- [ ] `sudo nmap -sV 192.168.56.20`
- [ ] `sudo nmap -O 192.168.56.20`
- [ ] `sudo nmap -sV -O -oA scans/baseline 192.168.56.20`
- [ ] `ss -tulpn` on the target

Before saving, crop out personal usernames, the Windows host name and email addresses.
