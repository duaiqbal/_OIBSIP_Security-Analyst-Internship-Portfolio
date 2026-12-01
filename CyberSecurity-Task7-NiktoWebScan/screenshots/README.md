# Screenshots checklist

Take one screenshot per item, with the command visible above its output.

- [ ] `nikto -Version`
- [ ] The HTTP scan and its summary
- [ ] The HTTPS scan and its summary
- [ ] `curl -I http://192.168.56.20`
- [ ] `openssl s_client -connect 192.168.56.20:443 </dev/null`
- [ ] One manual check for each rated finding

Before saving, crop out personal usernames, the Windows host name and email addresses.
