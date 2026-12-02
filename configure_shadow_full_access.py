#!/usr/bin/env python3
"""Configure full Shadow API enforcement in the project's .env.

Only the requested Shadow flags are changed. Existing endpoint/API-key values
and all unrelated settings are preserved. A timestamped backup is created.
"""
from datetime import datetime
from pathlib import Path
import os
import shutil
import sys

ENV = Path(".env")
VALUES = {
    "SHADOW_ENFORCEMENT_ALL_ACCESS": "1",
    "SHADOW_ENFORCEMENT_IPS": "",
    "SHADOW_ENFORCEMENT_VLANS": "10,20,30,40,50",
    "SHADOW_API_LIVE": "1",
    "SHADOW_API_CONTINUOUS": "1",
    "SHADOW_ENFORCE": "1",
    "SHADOW_AUTO_UNBLOCK": "1",
}

if not ENV.is_file():
    print("ERROR: .env not found; run this from the project directory.")
    sys.exit(1)

stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup = ENV.with_name(f".env.backup-before-full-shadow-{stamp}")
shutil.copy2(ENV, backup)

lines = ENV.read_text().splitlines()
seen = set()
out = []

for line in lines:
    stripped = line.lstrip()
    if stripped.startswith("#") or "=" not in line:
        out.append(line)
        continue

    prefix, current = line.split("=", 1)
    key = prefix.strip()
    if key in VALUES:
        # Preserve indentation and use a canonical KEY=value form.
        indent = prefix[: len(prefix) - len(prefix.lstrip())]
        out.append(f"{indent}{key}={VALUES[key]}")
        seen.add(key)
    else:
        out.append(line)

for key, value in VALUES.items():
    if key not in seen:
        out.append(f"{key}={value}")

ENV.write_text("\n".join(out) + "\n")
try:
    os.chmod(ENV, 0o600)
except OSError:
    pass

print(f"Updated: {ENV}")
print(f"Backup:  {backup}")
print("Enabled: LIVE, CONTINUOUS, ENFORCE, AUTO_UNBLOCK, ALL_ACCESS")
print("Scope:   VLANs 10,20,30,40,50; IP allowlist empty")
print("Secrets and endpoint values were preserved and not printed.")
