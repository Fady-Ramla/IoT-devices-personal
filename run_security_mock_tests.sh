#!/usr/bin/env bash
set -eu

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

TESTS=(
  tests/test_shadow_enforcement.py
  test_security_link_quarantine.py
  tests/test_security_block_link_recovery.py
  test_load_balancer_failover.py
  tests/test_load_balancer_dns.py
  tests/test_lb_health_monitor.py
  tests/test_vip_security_integration.py
  tests/test_link_failure_recovery.py
)

for test_file in "${TESTS[@]}"; do
  printf '\n===== %s =====\n' "$test_file"
  python3 "$test_file" -v
done

printf '\nAll security mock tests passed.\n'
