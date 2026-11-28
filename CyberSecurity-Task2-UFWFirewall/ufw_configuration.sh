#!/usr/bin/env bash
set -euo pipefail
# ufw_configuration.sh: idempotent UFW setup for the Target_VM (lab 192.168.56.0/24).
# Dry run by default; pass --apply to change the firewall.
#
# Lockout safeguards:
#   1) Take a VM snapshot first, so a bad rule set can be rolled back.
#   2) Run from the VirtualBox console, not over SSH.
#   3) The SSH allow rule is added before ufw is enabled.
#
# Usage: sudo ./ufw_configuration.sh [--apply]

LAB_SUBNET=192.168.56.0/24
SSH_PORT=22

# One array drives both print_plan and apply_rules, so the plan shown is
# exactly what runs.
RULES=(
  # Start clean: drops old rules so re-runs give identical results.
  "--force reset"
  # Nothing comes in unless a rule below allows it.
  "default deny incoming"
  # Updates and DNS from the VM still work.
  "default allow outgoing"
  # Admin SSH only from the lab subnet.
  "allow from ${LAB_SUBNET} to any port ${SSH_PORT} proto tcp"
  # Plain HTTP closed; Apache is served on 443.
  "deny 80/tcp"
  # HTTPS for the web service.
  "allow 443/tcp"
  # Log blocked packets without flooding the logs.
  "logging low"
  # SSH is already allowed above, so enabling cannot lock us out.
  "--force enable"
)

usage() {
  echo "usage: $0 [--apply]" >&2
}

require_root() {
  [[ ${EUID} -eq 0 ]] || { echo "error: run as root" >&2; exit 1; }
}

require_ufw() {
  command -v ufw >/dev/null || { echo "error: ufw not installed" >&2; exit 1; }
}

print_plan() {
  printf 'ufw %s\n' "${RULES[@]}"
}

apply_rules() {
  local rule
  local -a args
  for rule in "${RULES[@]}"; do
    read -ra args <<< "${rule}"
    ufw "${args[@]}"
  done
  ufw status verbose
}

APPLY="${1:-}"
if [[ -n ${APPLY} && ${APPLY} != "--apply" ]]; then
  usage
  exit 2
fi

require_root
require_ufw
print_plan

if [[ ${APPLY} != "--apply" ]]; then
  echo "dry run: no changes made"
  exit 0
fi

apply_rules
