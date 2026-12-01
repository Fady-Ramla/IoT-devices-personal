# IOT-API-Merge — Review and Coverage

## Merge scope and policy

This branch combines `api-runtime-latest-20261111` (`853a675b92530401aecae859000d1719a0ec3865`) and `iot-simulator-integration` (`ed69ca6b87cc72b3c03604189e6138386ae201aa`). The first-stage source merge is `7d3310b2c8f0934d1af6baeafe2ed7c7a6c13e4b`, with API-latest first and IoT-simulator second so API-latest remains the configuration baseline. The requested remote branch already existed at `d51f28512d57a2550d74fda8aa84667bea65e17a`; the final reconciliation is a normal merge of that branch into the source merge, preserving its VIP takeover/failover history. No force-push is intended.

A path-inventory check found 649 distinct tracked paths across the two source trees. Every one is present in this merge worktree except the single tracked authentication environment file intentionally removed from the merged snapshot: `New_Datasets/experiments/app_v2_auth.env`. Its placeholder replacement is `New_Datasets/experiments/app_v2_auth.env.example`. Git history is retained, so the removed credential may still be recovered from the IoT parent/history: rotate it and do not reuse it. No credential value is reproduced here.

The static regression audit is `tests/test_merge_branch_coverage.py`. It checks both source-parent inventories, required route/method contracts, network/security operations, simulator modes, dataset compatibility, and key data artifacts. It verifies presence and source-tree retention; it does **not** assert that a live Mininet/Ryu deployment has successfully installed flows or completed a failover.

## Reconciliation decisions

| Area | Active merged implementation | Preserved branch-specific behavior |
|---|---|---|
| Runtime/topology/service setup | API-latest `mininet/Real_network_topology.py`, controller/API configuration, and load-balancer behavior | IoT direct-push is selectable with `IOT_SIMULATOR_MODE=push`; API polling remains the default. IoT-specific older topology artifacts also remain in source inventory. |
| IoT simulator | Combined `mininet/iot_device_simulator.py` | Supports private sensor-serving/polling and authenticated direct-push telemetry. The topology rejects push mode when the required live ingestion token/service is absent. |
| Security actions | `traffic_monitor_merged.py` and `topology_monitor.py` | Static coverage includes `BLOCK`, `UNBLOCK`, `NOT_BLOCK`, device block/unblock, link isolation/restoration/metric updates, flow rerouting and path-history operations. `/shadow/verdict` retains explicit-IP allowlisting by default and the opt-in `SHADOW_ENFORCEMENT_ALL_ACCESS` path with fail-closed VLAN inventory, access-endpoint, and MAC/VLAN identity checks. |
| Network read APIs | API-latest `runtime_network_api.py` | Topology/hosts/links/paths, switch stats, firewall, resilience, IoT telemetry, VLAN and load-balancer endpoints are audited. |
| Network-action facade | `api/network_api.py` is the authenticated IoT-compatible standalone facade; the active collector already owns the equivalent `/network/action` route | The API-latest facade is preserved as `api/network_api_api_runtime_legacy.py`. Do not load both facades in one Ryu WSGI app; they register the same path. |
| VLAN behavior | API-latest topology and service/VLAN configuration remains active | The IoT branch's unique 11-host `configure_ovs_vlans` helper is retained in `mininet/vlan_config_iot_legacy.py`; it is a compatibility artifact, not the active 38-host configuration. |
| Dataset collection/building | API-latest manifest/lifecycle-aware `New_Datasets/scripts/build_dataset.py`, quality gates and packet-in batch tooling remain active | IoT canonical source/target/access-switch filtering is preserved as runnable `New_Datasets/scripts/build_dataset_iot_canonical.py`; IoT group-split validation, equal-per-run weighting, and row/run metrics are preserved as `New_Datasets/scripts/train_models_iot_run_grouped.py`. Other branch-exclusive dataset scripts/reports remain in their original paths. |
| Data artifacts | API `traffic_features.csv` is unchanged; metadata is unioned by exact row identity | Incompatible IoT Packet-In data remains separate as `traffic_features_packetin_iot.csv`; both collection reports and README variants remain. |

The four compatibility copies are byte-for-byte source snapshots; the coverage test pins their SHA-256 digests. They are not imported by the active API-latest runtime automatically. This avoids accidentally mixing legacy VLAN/service configuration with the selected API-latest service setup.

## Review findings and limits

- `mininet/service_registry.py` and its contract test are preserved, but the registry is standalone and is **not wired into active service/load-balancer selection**. Do not infer runtime service discovery or failover from the registry test passing; API-latest's configured services remain authoritative.
- `New_Datasets/scripts/build_dataset_iot_canonical.py` retains the IoT source/target/access-switch filtering, but its manifest handling needs stricter validation before being treated as a trusted production builder: duplicate manifest run IDs can overwrite earlier rows, and missing/unknown runs should be rejected or reported explicitly. The API-latest lifecycle-safe builder remains the active default.
- Static route/operation coverage does not establish that a Shadow verdict is authenticated end-to-end, that enforcement reached OVS, or that the LB's health observations reflect a live backend. Confirm those behaviors on the VM with the intended tokens and actual server processes.
- The VM transcript supplied for this task shows a dirty checkout with local deletions and substantial untracked data/model artifacts after raw-data archiving. Do not apply `git reset --hard`, `git clean`, or an unreviewed checkout over that tree. Fetch first, preserve local work, and use a separate worktree or a backup on a volume with adequate free space.

## Automated coverage

`tests/test_merge_branch_coverage.py` asserts:

- both original tips are the two merge parents (or the two sides of the active merge before commit);
- all source-tree paths remain present, except the intentionally redacted credential path above;
- `/network/action`, `/shadow/verdict`, `/security/decision`, link isolate/restore/metric, and dataset run/status routes with their HTTP methods;
- runtime health, IoT telemetry, topology inventory/path, stats, VLAN, load-balancer, firewall, and resilience read routes;
- BLOCK/UNBLOCK/NOT_BLOCK markers, host block/unblock, link isolation/recovery, active-flow rerouting, path-history operations, and guarded Shadow `ALL_ACCESS` endpoint/VLAN validation;
- IoT poll/serve and authenticated direct-push simulator modes, API-latest topology/service configuration, and service registry behavior;
- the two dataset builders/trainers and schemas remain distinct; both collection reports and the 162-row union metadata artifact remain readable.

A passing static test means the operations are present in the checked-in tree. It does not prove live security behavior, OVS rule installation, data quality of newly collected data, or successful application-level failover.

## Sandbox verification completed

- Final full discovery: `python3 -m unittest discover -s tests -v` ran 98 tests; 94 passed and 4 errored at import time because `networkx` is unavailable for three topology/security test modules and `ryu` is unavailable for the OpenFlow test. There were no remaining assertion failures after restoring the remote branch's Shadow `ALL_ACCESS` checks and reconciling the malformed-JSON assertion with the active API-latest response.
- Targeted regression suites passed: 50 tests across merge coverage, VIP takeover/Security dispatch, host block/reroute, SSH backend startup, and Shadow enforcement; 7 load-balancer failover tests; 6 DNS timeout and IoT polling tests; and 3 DNS-balancer health/failover tests. The merge coverage suite confirms source path retention and required operation/routes.
- `python3 mininet/test_service_registry.py` passed; `python3 test_attack_manager_drain_recovery.py` passed both timeout/latch cleanup checks. AST parsing passed for 234 Python files.
- `git diff --check` reports pre-existing trailing whitespace/hard linebreaks in retained source snapshots and the firewall Markdown/Python compatibility copies; no conflict markers or unmerged paths remain. No live Ryu, Mininet, OVS, VPN, Ngrok, or backend process was started in this sandbox.

## Security review

- The tracked `app_v2_auth.env` was removed from the merge snapshot, replaced with a placeholder example, and is excluded by `.gitignore`.
- Since the secret was already committed on the source branch, deleting it in this merge does not erase it from Git history. Rotate/revoke it before any shared or production deployment.
- The known local demo API token was replaced with `<YOUR_LOCAL_API_TOKEN>` in the five endpoint/demo guides. Earlier commits may still contain that token; rotate it if it was ever used as a live credential.
- Keep real API/control/ingest tokens out of shell history and repository files. Use the approved VM-local environment file/secret store.
- `shadow_verdict_gate.py` is a separate dry-run-by-default helper and is **not** the live collector path. The active collector's `/shadow/verdict` route and execution method are separately covered by source inspection; live Shadow API credentials/connectivity are not tested here.
- The standalone network facades must not be loaded together because their route overlaps.

## VM runtime verification still required

The sandbox does not provide the project's live Ryu/Mininet/OVS environment, real backend processes, or the user's VPN/Ngrok endpoint. Before treating the integration as operational, run on the VM:

1. Start Ryu with the API-latest app/service configuration and start the Mininet topology; confirm all six switches and intended hosts/links appear in `/topology/switches`, `/topology/hosts`, and `/topology/links`.
2. Check `/health`, `/controller/state`, `/stats/flow/<dpid>`, `/stats/port/<dpid>`, `/firewall/status`, `/firewall/rules`, and `/network/load-balancer/stats` with the deployment's authentication headers.
3. Exercise permitted and denied host-to-service reachability, device BLOCK/UNBLOCK/NOT_BLOCK, and verify `/firewall/events` plus installed switch flows.
4. Isolate a test inter-switch link, confirm affected active flows receive an alternate path and a reroute event, then restore the link and confirm recovery in `/network/events`, `/topology/paths`, and switch stats.
5. Stop one service backend at a time (HTTP/HTTPS/DNS/SSH where configured); confirm the relevant primary/backup load balancer's failover counters/backend selection. Separately test Ryu-managed redirection only if the documented scenario is intended to bypass a failed LB.
6. Submit valid and invalid Shadow verdicts using the agreed external payload/auth contract; verify the safe rejection path and, only when explicitly configured, actual device block/unblock enforcement.
7. Run the simulator in both default API-polling and opt-in direct-push modes and verify accepted telemetry through the API and the collector.

Record the VM outputs and test date in the project test evidence after those checks. Do not report these live checks as passed until executed.
