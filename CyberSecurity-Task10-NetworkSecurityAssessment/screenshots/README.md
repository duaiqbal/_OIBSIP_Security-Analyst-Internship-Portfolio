# Screenshots checklist

Take one screenshot per item, with the command visible where there is one.

- [ ] Full port scan: `sudo nmap -p- -sV -O -oA scans/baseline -oN nmap_results.txt 192.168.56.20`
- [ ] `capinfos wireshark_capture.pcap` showing at least 5 minutes
- [ ] Wireshark view with HTTP, DNS and ARP traffic
- [ ] `python3 tools/build_register.py register ...` and the resulting register
- [ ] UFW applied on the target (`sudo ufw status verbose`)
- [ ] Re-scan: `sudo nmap -sV -oX scans/post_ufw.xml 192.168.56.20`
- [ ] `python3 tools/build_register.py diff ...` and `before_after.md`

Before saving, crop out personal usernames, the Windows host name and email addresses.
