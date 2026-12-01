# Screenshots checklist

Take one screenshot per item, with the command visible above its output.

- [ ] `bash -n ufw_configuration.sh` (no output means no syntax errors)
- [ ] Dry run: `sudo ./ufw_configuration.sh`
- [ ] Apply: `sudo ./ufw_configuration.sh --apply`
- [ ] `sudo ufw status verbose`
- [ ] Second apply and the `diff` of the two status files
- [ ] `nmap -p 22,80,443 192.168.56.20` from the Analyst VM
- [ ] `curl --max-time 5 http://192.168.56.20` and its exit code
- [ ] `sudo grep "UFW BLOCK" /var/log/ufw.log`

Before saving, crop out personal usernames, the Windows host name and email addresses.
