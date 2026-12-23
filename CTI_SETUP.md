# CTI integration for Self-Adaptive Firewall

## What this update does
Adds an AbuseIPDB IP-reputation layer to the existing Python 5-second detector and adds a CTI panel to the existing static dashboard. It uses Python's standard library, so no new Python package is required. It does not replace Scapy, Isolation Forest, the existing behavior rules or nftables.

### Files supplied (copy into the existing project root)
- cti/__init__.py, cti/abuseipdb.py: background HTTPS worker, IPv4 validation, cache, bounded queue, budget, allowlist and risk enrichment.
- cti/check.py: explicit one-off authenticated API check, no firewall action.
- detection/live_detector.py: initialize CTI, enrich after source analysis, pass combined evidence to risk engine, protect management sources.
- detection/risk_engine.py: use the maximum of existing window risk and CTI-corroborated source risk; preserve original scoring.
- detection/dashboard_logger.py: include CTI provider status, source evidence and selected source risk in stats.json.
- dashboard/index.html, dashboard/scripts.js, dashboard/styles.css: CTI panel, filterable current-window source table, provider status and redesigned responsive dark appearance.
- tests/test_cti_integration.py: seven offline automated tests.
- tests/test_full_firewall.py: corrected an existing assertion (65 + 10 = 75, so BLOCK, not BLOCK_AND_ALERT).
- CTI_SETUP.md: this file.

Keep all other existing files, including the model, nftables controller, requirements.txt, and codes.txt. This is an overlay, not a standalone repository. Back up or commit local changes before extracting. No .git, keys or generated runtime data are in the patch.

## 1. Apply the patch from Ubuntu
Change into your existing project directory (where requirements.txt is located). Save the patch ZIP somewhere outside the project, e.g. Downloads. Back up modified files or commit changes first.
```bash
cd ~/self-adaptive-firewall
unzip -o ~/Downloads/firewall-cti-update.zip
git status --short
```
Adjust the paths to your actual directories.

## 2. Python and system dependencies
Reuse the original working venv to retain compatibility with your trained joblib/pickle model. Verify packages; pip check validates installed dependency requirements.
```bash
./venv/bin/python --version
./venv/bin/python -m pip check
./venv/bin/python -c 'import scapy, pandas, joblib, sklearn; print(sklearn.__version__)'
```
If the VM has no venv, create one with the same Python version as the original training environment. On Ubuntu, install required OS tools from official repositories, then install the unchanged requirements:
```bash
sudo apt update
sudo apt install python3-venv nftables unzip
python3 -m venv venv
./venv/bin/python -m pip install -r requirements.txt
```
The ZIP has a trained model but no baseline or runtime logs. Do not load an untrusted pickle, and do not blindly upgrade/downgrade scikit-learn/joblib to load an incompatible model. If the requirements pins are unavailable for your Python version, recover the original Python environment; if necessary collect clean authorized baseline traffic and retrain with the existing eight features. No model training is required just for CTI.

## 3. Configure AbuseIPDB
Create an account and API key using https://www.abuseipdb.com/ (API documentation: https://docs.abuseipdb.com/api/v2). Do not put the key into JS, stats.json, a Git commit, shell history or source files.
In the terminal where the detector will run:
```bash
read -rsp "Enter AbuseIPDB API key: " ABUSEIPDB_API_KEY; echo
export ABUSEIPDB_API_KEY
```
You can test the service before packet capture. Enter a public IPv4 address you are authorized to look up, rather than a real private/internal address. This sends the address to AbuseIPDB and makes one API request; it does not report or block it.
```bash
read -rp "Public IPv4 to check: " TEST_IP
./venv/bin/python -m cti.check "$TEST_IP"
```
Private/local/reserved/non-global IPs are not submitted. The key is sent in an HTTPS header. Lookups submit only a public IP and the report-age parameter, no packet payload. A 0 score means no current evidence from this source, not proof of safety.

## 4. Run offline tests (no sudo, API calls, packets or nft changes)
```bash
FIREWALL_ENFORCEMENT=0 ./venv/bin/python -m unittest discover -s tests -p test_cti_integration.py -v
FIREWALL_ENFORCEMENT=0 ./venv/bin/python -m firewall.test_decision_engine
PYTHONPATH=. FIREWALL_ENFORCEMENT=0 ./venv/bin/python tests/test_full_firewall.py
```
The full-firewall script needs Scapy; the new CTI tests do not.
The fake API unit tests use 8.8.8.8 and 1.1.1.1 only as in-memory strings; no claims about those real IPs and no network communication.

## 5. Run the detector (start in simulation)
From the root, identify the network interface and management/gateway addresses first:
```bash
ip -br addr
ip route show default
read -rp "Capture interface (e.g. enp0s3): " IFACE
read -rp "Trusted management IPs or CIDRs, comma separated: " SAFE_NETS
sudo --preserve-env=ABUSEIPDB_API_KEY env FIREWALL_INTERFACE="$IFACE" FIREWALL_ALLOWLIST="$SAFE_NETS" FIREWALL_ENFORCEMENT=0 ./venv/bin/python -m detection.live_detector
```
Always explicitly allowlist management peers (e.g. SSH client), gateway and critical services. The detector also protects its capture-interface IPv4 and loopback/link-local/multicast addresses. For offline loopback demonstration use IFACE=lo and stay in simulation; local addresses intentionally do not produce AbuseIPDB lookups.

Run as a module from project root so existing absolute imports resolve. A CTI error, disabled provider or missing score must not disable the original local detector. Lookups are queued asynchronously and can take effect in a later window if that source is still suspicious then. A CTI result alone never triggers blocking.

## 6. Dashboard (second terminal, no sudo)
```bash
cd ~/self-adaptive-firewall
python3 -m http.server 8765 --bind 127.0.0.1 --directory dashboard
```
Open http://127.0.0.1:8765/ in the VM's browser. Do not use file://; fetch requires HTTP. Keep the server local because stats.json contains security telemetry. Start one detector only. Dashboard Demo Mode is deliberately synthetic; switch it off for real stats.
The CTI section shows ready/disabled/backoff/budget, successful lookup time, requests, cache and pending counts, and local, provider and combined risk. Pending, missing and not-public-IP are not clean verdicts. If normal traffic is not suspicious, there may be no CTI API calls; this is expected.

## 7. Risk policy
The example policy (tune against your normal traffic in simulation) keeps existing source heuristics:
- local 40 points for many destination ports; 25 for a high SYN count; 25 for high packet rate.
- If AbuseIPDB has >=3 reports in the requested 30-day period, score 90–100 adds 25 and 70–89 adds 10; otherwise add zero.
- A source must still have combined source risk >=65, must not be protected, and overall window action must be BLOCK/BLOCK_AND_ALERT before enforcement.
- Overall risk = max(original window score, highest same-source CTI-corroborated combined score). Existing decision thresholds remain <30 ALLOW, 30–59 MONITOR, 60–79 BLOCK, >=80 BLOCK_AND_ALERT. If no qualified source exists, MONITOR instead.
- E.g. behavior 40 + provider score 96/100, five reports = 65 combined; behavior 25 + same bonus = 50 (no blocking). A high reputation score with no local candidate is not queried or used as a block.
- Cache results for 6h; only up to 3 candidates queued per window; one worker, 16 outstanding lookups, up to 4096 cached entries, maximum 900 actual API requests per running process per UTC day, error backoff. Provider quota is authoritative; the local request counter resets on restart and cannot account for other API clients. It is not a persistent quota. Async, cache and source filtering keep the capture loop responsive.
- AbuseIPDB lists/checks are advisory. False positives, shared IPs and spoofed sources remain possible.

## 8. Real enforcement only after testing
The existing nftables table is inet ai_firewall, chain forward, sets blocked_sources and temporary_blocked_sources. Existing blocks expire after 180s. In the current project this filters routed IPv4 traffic only, not INPUT/OUTPUT traffic to or from Ubuntu itself. Never load the supplied nftables_backup_day16.txt wholesale; it contains other chains and rules. Never flush the whole ruleset.
Use the already configured isolated lab namespace named firewall only if it exists:
```bash
ip netns list
sudo ip netns exec firewall ip -br addr
sudo ip netns exec firewall nft list ruleset
```
Choose its ingress interface and protect its management addresses. Running both detection and nft commands inside the same namespace avoids accidentally installing host firewall rules. For a private-only lab, disable CTI by leaving the key unset inside the namespace; the offline tests verify enrichment.
```bash
read -rp "Lab namespace interface: " LAB_IFACE
read -rp "Lab management allowlist: " LAB_SAFE
sudo ip netns exec firewall env -u ABUSEIPDB_API_KEY NFT_NETNS= FIREWALL_INTERFACE="$LAB_IFACE" FIREWALL_ALLOWLIST="$LAB_SAFE" FIREWALL_ENFORCEMENT=1 ./venv/bin/python -m detection.live_detector
```
Run only on your isolated, authorized test network, with console access and known rollback. Use the existing benign lab traffic or controlled test harness, not an external network. If lab has approved internet egress, CTI can be enabled there later by retaining the key through sudo; the API worker needs working DNS/HTTPS. The private lab addresses still cannot match the public reputation API.
Check actual active blocks and forwarding counters in a separate shell:
```bash
sudo ip netns exec firewall nft list set inet ai_firewall temporary_blocked_sources
sudo ip netns exec firewall nft list chain inet ai_firewall forward
```
The set is created lazily when a qualified block is first attempted. An element shows a configured rule target, not proof traffic was dropped. Counter increases under matching routed traffic verify enforcement. The dashboard counts successful controller blocks, not packets dropped. Stop detector with Ctrl+C; temporary entries expire automatically. For rapid rollback in the isolated namespace only, remove the specific temporary test entry with the existing blocklist manager's remove_temporary_blocked_ip function, or wait 180 seconds; do not delete the whole ruleset. If testing host INPUT protection, design a separate input chain under review rather than modifying forwarding behavior blindly.

## 9. Troubleshooting
- No lookups: Check interface, key, current suspicious sources, provider state and public IPv4 eligibility. Local 127.0.0.1 or 10.x.x.x tests will never query.
- HTTP 401/403: Check key and provider account. HTTP 429: quota; wait, use cache. Other errors: confirm HTTPS/DNS connectivity. No reputation score on failure.
- Dashboard stale: confirm the detector is writing dashboard/stats.json and that you are serving dashboard/, not the repo root. Use one detector and refresh the page.
- Real blocking seems ineffective: check which namespace has rules, correct forwarding path, action and source risk; loopback does not use forward hook.
- Existing capture holds packets in memory for each window. This is suitable for the current lab, not proven high-volume production performance. Avoid running redundant packet sniffers; use a later streaming bounded feature accumulator if scaling.

## Verification status
Seven offline CTI tests passed, Python sources compiled, JavaScript syntax checked. No real API key, Scapy runtime, compatible model environment or isolated nftables VM was available in the review environment; live end-to-end capture and real enforcement were not executed. Browser rendering could not be verified because the local Chromium executable was missing. Review the layout on your VM. No real firewall rules were changed.
