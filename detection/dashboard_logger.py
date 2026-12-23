"""Dashboard telemetry for the self-adaptive firewall.

This module only records detector results for the dashboard. It does not make
firewall decisions or perform blocking itself.
"""

import json
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path

from firewall.firewall_controller import REAL_ENFORCEMENT, TEMP_BLOCK_DURATION
from firewall.blocklist_manager import (
    nft_command,
    NFT_FAMILY,
    NFT_TABLE,
    NFT_SET,
    NFT_TEMP_SET,
)


DASHBOARD_DIR = Path(__file__).resolve().parents[1] / "dashboard"
STATS_FILE = DASHBOARD_DIR / "stats.json"

stats = {
    "total_packets": 0,
    "total_windows": 0,
    "normal_windows": 0,
    "anomalous_windows": 0,
    "incidents": 0,
    "successful_blocks": 0,
    "blocked_ips": [],
    "events": [],
    "traffic": [],
    "distribution": {},
    "latest_event": None,
    "risk_score": 0,
    "severity": "Unknown",
    "active_blocks": None,
    "mode": "Real enforcement" if REAL_ENFORCEMENT else "Simulation",
    "updated": 0,
    "cti": {"state": "waiting", "sources": []},
}

# Metadata is retained while this detector process is running. nftables itself
# remains the source of truth for whether an address is currently blocked.
last_seen = {}
block_details = {}


def _expiry_seconds(value):
    """Convert nftables expiry values such as '58s' or '2m' to seconds."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return max(0, int(value))
    if isinstance(value, str):
        match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", value)
        if not match:
            return None
        amount = float(match.group(1))
        unit = match.group(2) or "s"
        multiplier = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        return max(0, int(amount * multiplier))
    return None


def _extract_elements(payload):
    """Yield (IP, remaining-seconds) from nftables JSON set output."""
    for obj in payload.get("nftables", []):
        set_obj = obj.get("set", {}) if isinstance(obj, dict) else {}
        for item in set_obj.get("elem", []) or []:
            elem = item.get("elem", item) if isinstance(item, dict) else item
            if isinstance(elem, dict):
                ip_value = elem.get("val")
                expires = _expiry_seconds(elem.get("expires"))
            else:
                ip_value = elem
                expires = None
            if isinstance(ip_value, str):
                yield ip_value, expires


def active_blocks():
    """Read currently active permanent and temporary nftables block sets.

    Returns None when real enforcement is disabled or the blocklist cannot be
    read. A failure reading one set does not prevent reading the other set.
    """
    if not REAL_ENFORCEMENT:
        return None

    rows = []
    read_any_set = False
    errors = []

    for set_name, kind in ((NFT_SET, "Permanent"), (NFT_TEMP_SET, "Temporary")):
        try:
            result = subprocess.run(
                nft_command("-j", "list", "set", NFT_FAMILY, NFT_TABLE, set_name),
                capture_output=True,
                text=True,
                timeout=3,
                check=True,
            )
            payload = json.loads(result.stdout or "{}")
            read_any_set = True

            for ip_value, remaining in _extract_elements(payload):
                metadata = dict(block_details.get(ip_value, {}))
                rows.append({
                    "ip": ip_value,
                    "kind": kind,
                    "remaining": remaining if kind == "Temporary" else None,
                    "attack": metadata.get("attack", "Unknown (metadata unavailable)"),
                    "reason": metadata.get("reason", "Not recorded"),
                    "blocked_at": metadata.get("blocked_at", "Unknown"),
                    "duration": metadata.get(
                        "duration", TEMP_BLOCK_DURATION if kind == "Temporary" else None
                    ),
                    "source_risk": metadata.get("source_risk"),
                })
        except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError) as error:
            errors.append(f"{set_name}: {error}")

    if not read_any_set:
        return None

    # Expose partial results if one set could not be queried; include a warning
    # so the UI does not imply that both sets were successfully inspected.
    if errors:
        stats["blocklist_warning"] = "; ".join(errors)
    else:
        stats.pop("blocklist_warning", None)

    return rows


def _write_stats():
    DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
    temporary_file = DASHBOARD_DIR / "stats.tmp"
    temporary_file.write_text(
        json.dumps(stats, ensure_ascii=False, allow_nan=False),
        encoding="utf-8",
    )
    temporary_file.replace(STATS_FILE)


def update_dashboard(
    ai_status,
    anomaly_score,
    attack_result,
    risk_result,
    firewall_result,
    source_ip,
    execution_result,
    features=None,
    packet_count=0,
    cti_status=None,
    cti_sources=None,
):
    """Record one completed detection window for the dashboard."""
    now = time.time()
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    display_time = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    features = features or {}
    attack_result = attack_result or {}
    risk_result = risk_result or {}
    firewall_result = firewall_result or {}

    action = firewall_result.get("action", "UNKNOWN")
    attack = attack_result.get("attack_type", "Unknown") or "Unknown"
    reasons = attack_result.get("reasons", []) or []
    confidence = attack_result.get("confidence", "Not available")
    risk_score = float(risk_result.get("risk_score", 0) or 0)
    severity = risk_result.get("severity", "Unknown")

    cti_sources = cti_sources or []
    stats["cti"] = dict(cti_status or {"state": "disabled"})
    stats["cti"]["sources"] = [
        {"ip": row["source_ip"], "local_risk": row["local_risk"],
         "combined_risk": row["risk_score"], "bonus": row["cti_bonus"],
         **row["cti"]}
        for row in cti_sources[:50]
    ]
    suspicious = (
        any(row["cti_bonus"] > 0 for row in cti_sources)
        or ai_status == "ANOMALY"
        or attack not in ("Unknown", "NORMAL / UNKNOWN", "Normal Traffic")
    )

    stats["total_packets"] += max(0, int(packet_count or 0))
    stats["total_windows"] += 1
    if ai_status == "ANOMALY":
        stats["anomalous_windows"] += 1
    else:
        stats["normal_windows"] += 1

    stats["risk_score"] = risk_score
    stats["severity"] = severity

    successful_block = (
        REAL_ENFORCEMENT
        and execution_result is True
        and action in ("BLOCK", "BLOCK_AND_ALERT")
        and bool(source_ip)
    )

    if successful_block:
        stats["successful_blocks"] += 1
        if source_ip not in stats["blocked_ips"]:
            stats["blocked_ips"].append(source_ip)
        block_details[source_ip] = {
            "attack": attack,
            "reason": "; ".join(str(item) for item in firewall_result.get("source_reasons", reasons)) or "No reason supplied",
            "blocked_at": display_time,
            "blocked_at_epoch": now,
            "duration": TEMP_BLOCK_DURATION,
            "source_risk": firewall_result.get("source_risk"),
        }

    if action in ("BLOCK", "BLOCK_AND_ALERT"):
        if not REAL_ENFORCEMENT:
            execution_status = "Simulation — not enforced"
        elif execution_result is True:
            execution_status = "Successful real block"
        elif execution_result is False:
            execution_status = "Block failed"
        else:
            execution_status = "Execution not confirmed"
    elif execution_result is False:
        execution_status = "Execution failed"
    else:
        execution_status = "No block requested"

    event = {
        "time": display_time,
        "timestamp": timestamp,
        "source_ip": source_ip or attack_result.get("source_ip") or "Unidentified",
        "attack_type": attack if attack != "NORMAL / UNKNOWN" else "Unknown",
        "confidence": confidence,
        "reasons": [str(item) for item in reasons],
        "ai_status": ai_status,
        "anomaly_score": float(anomaly_score),
        "risk_score": risk_score,
        "severity": severity,
        "action": action,
        "execution": execution_status,
        "duration": TEMP_BLOCK_DURATION if successful_block else None,
        "blocked": successful_block,
        "decision_note": firewall_result.get("decision_note"),
        "source_cti": firewall_result.get("source_cti"),
        "source_risk": firewall_result.get("source_risk"),
        "source_local_risk": firewall_result.get("source_local_risk"),
    }

    if suspicious:
        key = (event["source_ip"], event["attack_type"])
        if now - last_seen.get(key, 0) > 30:
            stats["incidents"] += 1
            distribution = stats["distribution"]
            distribution[event["attack_type"]] = distribution.get(event["attack_type"], 0) + 1
        last_seen[key] = now
        stats["latest_event"] = event
        stats["events"] = [event] + stats["events"][:49]

    stats["traffic"] = (
        stats["traffic"] + [{
            "time": datetime.now().astimezone().strftime("%H:%M:%S"),
            "pps": float(features.get("packets_per_second", 0) or 0),
            "block": successful_block,
        }]
    )[-60:]

    stats["active_blocks"] = active_blocks()
    stats["mode"] = "Real enforcement" if REAL_ENFORCEMENT else "Simulation"
    stats["updated"] = now
    _write_stats()


def empty_window(cti_status=None):
    """Publish a heartbeat when a capture window contains no packets."""
    update_dashboard(
        "NORMAL",
        0,
        {"attack_type": "Unknown", "reasons": []},
        {"risk_score": 0, "severity": "No traffic"},
        {"action": "ALLOW"},
        None,
        None,
        features={},
        packet_count=0,
        cti_status=cti_status,
    )
