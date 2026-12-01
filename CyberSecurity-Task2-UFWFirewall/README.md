# Task 2: UFW Firewall Configuration

## Objective

Configure a host firewall on the target VM so that only the needed services are reachable, and show the effect with scans from the Analyst VM.

## Lab environment

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali)
- Target VM `192.168.56.20` (Ubuntu Server), where the firewall is configured
- Both machines are owned by the author.

## Tools used

- UFW on Ubuntu Server
- bash (`ufw_configuration.sh`)
- Nmap and curl for testing from the Analyst VM

## Safeguards

- Take a VM snapshot first, so a bad rule set can be rolled back.
- Run the script from the VirtualBox console, not over SSH.
- The SSH allow rule is added before UFW is enabled, so enabling cannot lock out the admin.

## Rules applied

The script runs these rules in order. It is a dry run unless `--apply` is passed.

| Rule | Why |
| --- | --- |
| `--force reset` | Start clean: drops old rules so re-runs give identical results. |
| `default deny incoming` | Nothing comes in unless a rule below allows it. |
| `default allow outgoing` | Updates and DNS from the VM still work. |
| `allow from 192.168.56.0/24 to any port 22 proto tcp` | Admin SSH only from the lab subnet. |
| `deny 80/tcp` | Plain HTTP closed; Apache is served on 443. |
| `allow 443/tcp` | HTTPS for the web service. |
| `logging low` | Log blocked packets without flooding the logs. |
| `--force enable` | SSH is already allowed above, so enabling cannot lock us out. |

`limit 22/tcp` is deliberately not used, because it would overlap the subnet-scoped SSH allow rule.

## DROP vs REJECT

`deny` drops the packet without replying, so Nmap reports the port as filtered. `reject` would send back an error, and Nmap would report the port as closed.

## Steps performed

On the target VM:

1. Check the script syntax.
   ```
   bash -n ufw_configuration.sh
   ```
2. Dry run. Prints the plan and changes nothing.
   ```
   sudo ./ufw_configuration.sh
   ```
3. Apply the rules.
   ```
   sudo ./ufw_configuration.sh --apply
   ```
4. Save the firewall state.
   ```
   sudo ufw status verbose > evidence/ufw_status.txt
   ```
5. Idempotence check. Apply twice, save the status after each run, and compare the two files with `diff`. No difference is expected.
6. Look at the blocked traffic after testing from the Analyst VM.
   ```
   sudo grep "UFW BLOCK" /var/log/ufw.log
   ```
   Save a short excerpt in `evidence/ufw_log_excerpt.txt`.

On the Analyst VM:

7. Scan the three ports of interest.
   ```
   nmap -p 22,80,443 192.168.56.20 -oN evidence/post_ufw_nmap.txt
   ```
8. Try plain HTTP. A timeout is expected, so curl should exit with code 28.
   ```
   curl --max-time 5 http://192.168.56.20
   ```

## Expected vs observed

| Port | Expected | Observed |
| --- | --- | --- |
| 22 | open | _to be completed_ |
| 80 | filtered | _to be completed_ |
| 443 | open | _to be completed_ |

## Outcome

_To be completed with the real output from the lab run._

## Evidence files expected

- `evidence/ufw_status.txt`
- `evidence/post_ufw_nmap.txt`
- `evidence/ufw_log_excerpt.txt`
- `screenshots/` (see [screenshots/README.md](screenshots/README.md))

## References

- [Ubuntu UFW documentation](https://help.ubuntu.com/community/UFW)
