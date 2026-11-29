# Person 2 — Zero Trust/Ryu compatibility patch

This patch updates only `mininet/traffic_monitor_merged.py`. It is intended to align that file with the submitted current Zero Trust policy and `TopologyMonitor`; it does not generate data, run Ryu, or launch an attack.

## What changed

- Removed imports/references to obsolete `QUARANTINED`, `ACTION_QUARANTINE`, and `ACTION_RESTORE` names. The current policy uses only `TRUSTED`/`UNTRUSTED` trust states and separate explicit device actions.
- Made ordinary `ALLOW`, `KEEP_UNTRUSTED`, and `REROUTE` requests use the current `ZeroTrustDecision.validate_decision()` contract, requiring both `trust_state` and `trust_score`.
- Added `BLOCK_DEVICE`/`UNBLOCK_DEVICE` support that requires a MAC and delegates to `TopologyMonitor.block_device()`/`unblock_device()`. These actions do not mutate trust score/state.
- Removed the old TrafficMonitor-owned IPv4 quarantine rules. Device enforcement remains owned by `TopologyMonitor` and is keyed by MAC.
- Made `TrafficMonitorMerged` record packet features without issuing its own PacketOut forwarding; `TopologyMonitor` is the single forwarding owner in the supplied architecture.

## Important limits

- Static syntax and policy-name checks passed in the preparation environment.
- The preparation environment does not have Ryu, WebOb, or NetworkX installed, so this patch has **not** been integration-tested in the user's VM. Run the Ryu startup smoke test below before any attack.
- This patch does **not** yet add a `run_id` column to packet/flow CSV rows, and `attack_manager.py` writes metadata to a shared project file. Do not launch an attack yet; first confirm Ryu startup, then prepare the run-isolation/`run_id` patch before a pilot.
- The old `QUARANTINE`/`RESTORE` REST action names are no longer accepted. Device actions must send `action` plus a valid `mac`; `host_ip` is optional audit metadata. Ordinary trust decisions must send `host_ip`, `trust_state`, and numeric `trust_score`.

## Install carefully

From the project root on the Mininet VM:

```bash
cd ~/IoT-devices
BACKUP="mininet/traffic_monitor_merged.py.before_person2_zt_fix.$(date +%Y%m%d_%H%M%S)"
cp -a mininet/traffic_monitor_merged.py "$BACKUP"
mkdir -p /tmp/person2-zt-fix
# Copy this archive into the VM first, then extract only the patched file:
tar -xzf ~/person2-zt-capture-fix.tar.gz -C /tmp/person2-zt-fix
cp -a /tmp/person2-zt-fix/mininet/traffic_monitor_merged.py mininet/traffic_monitor_merged.py
```

If anything fails, restore the backup:

```bash
cp -a "$BACKUP" mininet/traffic_monitor_merged.py
```

## Safe startup smoke test — no attack

The submitted design has a separate `topology_monitor.py`; load both Ryu apps in the same process. Run from a fresh pilot directory so CSVs go there, not to the project root:

```bash
cd ~/IoT-devices
PROJECT="$HOME/IoT-devices"
PILOT_DIR=$(mktemp -d "$PROJECT/New_Datasets/raw/person2_zt_smoke_XXXXXX")
echo "Smoke-test directory: $PILOT_DIR"
cd "$PILOT_DIR"
PYTHONPATH="$PROJECT:$PROJECT/mininet${PYTHONPATH:+:$PYTHONPATH}" \
  ryu-manager "$PROJECT/topology_monitor.py" \
              "$PROJECT/mininet/traffic_monitor_merged.py"
```

Do not proceed unless Ryu remains running and its log confirms both `TopologyMonitor` and `TrafficMonitorMerged` initialize. This command itself sends no attack. Stop it with Ctrl+C after confirming startup. Send the startup log and the exact `PILOT_DIR` printed above. Do not run the Port_Scan pilot, SYN_Flood, or a batch plan yet.
