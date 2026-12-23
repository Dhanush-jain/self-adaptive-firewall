from detection.dashboard_logger import(update_dashboard , empty_window)
from scapy.all import sniff, get_if_addr
from pathlib import Path
from datetime import datetime
import pandas as pd
import joblib
import os
import ipaddress
import time

# ==========================================
# PROJECT MODULES
# ==========================================

from detection.attack_analyzer import analyze_attack

from detection.risk_engine import calculate_risk

from detection.source_analyzer import (
    analyze_packets,
    identify_suspicious_sources
)

from firewall.decision_engine import make_firewall_decision

from firewall.firewall_controller import execute_action
from cti.abuseipdb import (
    CTIService, enrich_sources, corroborated_risk, parse_allowlist, is_protected
)


# ==================================================
# 1. CONFIGURATION
# ==================================================

INTERFACE = os.getenv(
    "FIREWALL_INTERFACE",
    "enp0s3"
)

WINDOW_SECONDS = 5

# Minimum source-specific risk required for blocking
SOURCE_BLOCK_THRESHOLD = 65

# Explicitly protect management peers, gateways and trusted network ranges.
# Do not add the whole lab subnet if you intend to test its blocking.
PROTECTED_NETWORKS = parse_allowlist(os.getenv("FIREWALL_ALLOWLIST", ""))
local_ip = get_if_addr(INTERFACE)
if local_ip and local_ip != "0.0.0.0":
    PROTECTED_NETWORKS += parse_allowlist(local_ip)
cti_service = CTIService()

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_FILE = (
    PROJECT_ROOT
    / "models"
    / "trained"
    / "isolation_forest.pkl"
)


# ==================================================
# 2. ISOLATION FOREST FEATURES
# ==================================================

# IMPORTANT:
# These must remain the same features used
# when the Isolation Forest was trained.

FEATURES = [
    "packets_per_second",
    "bytes_per_second",
    "tcp_count",
    "udp_count",
    "icmp_count",
    "unique_source_ips",
    "unique_destination_ips",
    "unique_destination_ports"
]


# ==================================================
# 3. LOAD AI MODEL
# ==================================================

print("\n==========================================")
print("          AI FIREWALL LIVE DETECTOR")
print("==========================================")

print("\n[INFO] Loading Isolation Forest model...")

if not MODEL_FILE.exists():

    raise FileNotFoundError(
        f"Model file not found: {MODEL_FILE}"
    )

model = joblib.load(MODEL_FILE)

print("[SUCCESS] AI Model loaded successfully.")

print(f"[INFO] Network Interface : {INTERFACE}")

print(f"[INFO] Capture Window    : {WINDOW_SECONDS} seconds")

print(
    f"[INFO] Source Block Threshold : "
    f"{SOURCE_BLOCK_THRESHOLD}"
)

print("\n[INFO] Starting live traffic detection...")


# ==================================================
# 4. DISPLAY TRAFFIC FEATURES
# ==================================================

def display_traffic_features(features):

    print("\n========== TRAFFIC FEATURES ==========")

    display_features = [
        "packets_per_second",
        "bytes_per_second",
        "tcp_count",
        "udp_count",
        "icmp_count",
        "unique_source_ips",
        "unique_destination_ips",
        "unique_destination_ports",
        "tcp_syn_count",
        "tcp_rst_count",
        "unique_source_ports"
    ]

    for feature in display_features:

        print(
            f"{feature}: {features.get(feature, 0)}"
        )


# ==================================================
# 5. ATTACK TYPE CLASSIFICATION
# ==================================================

def classify_attack_type(features):

    pps = float(features.get("packets_per_second", 0) or 0)
    bps = float(features.get("bytes_per_second", 0) or 0)
    tcp_count = int(features.get("tcp_count", 0) or 0)
    syn_count = int(features.get("tcp_syn_count", 0) or 0)
    unique_ports = int(features.get("unique_destination_ports", 0) or 0)

    source_activity = features.get("source_activity", {}) or {}

    # Count only valid, specified IPv4 source addresses.
    valid_sources = {}
    for source_ip, stats in source_activity.items():
        try:
            parsed_ip = ipaddress.ip_address(source_ip)
        except ValueError:
            continue

        if parsed_ip.version == 4 and not (
            parsed_ip.is_unspecified or parsed_ip.is_multicast
        ):
            valid_sources[source_ip] = stats

    active_source_count = len(valid_sources)

    top_source_ip = None
    top_source_pps = 0.0
    port_scan_source = None
    slowloris_candidate = None

    for source_ip, stats in valid_sources.items():
        source_pps = float(stats.get("packets_per_second", 0) or 0)
        source_syn = int(stats.get("tcp_syn_count", 0) or 0)
        source_unique_ports = int(
            stats.get("unique_destination_ports", 0) or 0
        )

        if source_pps > top_source_pps:
            top_source_pps = source_pps
            top_source_ip = source_ip

        if source_unique_ports >= 15 and source_syn >= 20:
            port_scan_source = source_ip

        destination_ports = set(stats.get("destination_ports", []) or [])
        if (
            destination_ports.intersection({80, 443})
            and int(stats.get("tcp_count", 0) or 0) > 0
            and source_pps <= 20
        ):
            slowloris_candidate = source_ip

    # Display useful measurements in the classification result.
    traffic_summary = [
        f"Aggregate packet rate: {pps:.2f} packets/sec",
        f"Valid source IP count: {active_source_count}",
        f"TCP packets: {tcp_count}",
        f"TCP SYN packets: {syn_count}",
    ]

    # Priority 1: distributed high-rate traffic.
    if active_source_count >= 3 and pps >= 50:
        return {
            "attack_type": "POSSIBLE DDOS",
            "source_ip": None,
            "confidence": "Heuristic match - verify with real source hosts",
            "reasons": traffic_summary + [
                "High traffic observed from at least three valid source IPs."
            ]
        }

    # Priority 2: high-rate traffic from one or two sources.
    if pps >= 50 and 1 <= active_source_count <= 2:
        return {
            "attack_type": "POSSIBLE DOS",
            "source_ip": top_source_ip,
            "confidence": "Heuristic match",
            "reasons": traffic_summary + [
                "High traffic is concentrated on one or two source IPs."
            ]
        }

    # Priority 3: port scan.
    if (
        port_scan_source is not None
        or (unique_ports >= 15 and syn_count >= 20)
    ):
        return {
            "attack_type": "PORT SCAN",
            "source_ip": port_scan_source or top_source_ip,
            "confidence": "Heuristic match",
            "reasons": traffic_summary + [
                f"Unique destination ports: {unique_ports}"
            ]
        }

    # Priority 4: weak Slowloris-like indicator only.
    if slowloris_candidate is not None:
        return {
            "attack_type": "POSSIBLE SLOWLORIS-LIKE TRAFFIC (UNCONFIRMED)",
            "source_ip": slowloris_candidate,
            "confidence": "Low - HTTP connection-state validation required",
            "reasons": traffic_summary + [
                "Low-rate TCP traffic was observed on HTTP/HTTPS ports.",
                "Packet-window metrics alone cannot confirm Slowloris."
            ]
        }

    return {
        "attack_type": "NORMAL / UNKNOWN",
        "source_ip": top_source_ip,
        "confidence": "Insufficient indicators",
        "reasons": traffic_summary + [
            "No configured attack pattern matched."
        ]
    }


def display_attack_classification(classification):
    print("\n========== LIKELY ATTACK CLASSIFICATION ==========")
    print(f"Attack Type : {classification['attack_type']}")
    print(f"Confidence  : {classification['confidence']}")

    if classification.get("source_ip"):
        print(f"Suspected Source IP : {classification['source_ip']}")
    elif classification["attack_type"] == "POSSIBLE DDOS":
        print("Suspected Source IP : Multiple sources (see Source IP Analysis)")

    print("Indicators:")
    for reason in classification.get("reasons", []):
        print(f" - {reason}")


# ==================================================
# 6. DISPLAY SOURCE IP ANALYSIS
# ==================================================

def display_source_analysis(features, suspicious_sources):

    print("\n========== SOURCE IP ANALYSIS ==========")

    print(
        "Observed Source IPs:",
        [
            ip for ip in features.get("source_ips", [])
            if ip != "0.0.0.0"
        ]
    )

    source_activity = features.get(
        "source_activity",
        {}
    )

    for source_ip, stats in source_activity.items():

        print("\n--------------------------------------")

        print(f"Source IP       : {source_ip}")

        print(
            f"Packets         : "
            f"{stats['packet_count']}"
        )

        print(
            f"Packets/sec     : "
            f"{stats['packets_per_second']:.2f}"
        )

        print(
            f"TCP Count       : "
            f"{stats['tcp_count']}"
        )

        print(
            f"TCP SYN Count   : "
            f"{stats['tcp_syn_count']}"
        )

        print(
            f"TCP RST Count   : "
            f"{stats['tcp_rst_count']}"
        )

        print(
            f"Destination Ports: "
            f"{stats['unique_destination_ports']}"
        )


    # ======================================
    # SUSPICIOUS SOURCE RESULTS
    # ======================================

    print("\n========== SUSPICIOUS SOURCES ==========")

    if not suspicious_sources:

        print("[INFO] No suspicious source identified.")

        return

    for source in suspicious_sources:

        print("\nSuspicious Candidate")

        print(
            f"Source IP  : {source['source_ip']}"
        )

        print(
            f"Risk Score : {source['risk_score']}"
        )

        print(
            f"Reasons    : {source['reasons']}"
        )


# ==================================================
# 7. SELECT BLOCKING SOURCE IP
# ==================================================

def select_blocking_source(
    firewall_result,
    suspicious_sources
):

    selected_source_ip = None

    action = firewall_result.get(
        "action",
        "UNKNOWN"
    )

    # Blocking is considered only when
    # the decision engine requests blocking.

    if action not in (
        "BLOCK",
        "BLOCK_AND_ALERT"
    ):

        firewall_result["source_ip"] = None

        return None


    # Select sources that meet the threshold.

    qualified_sources = [

        source

        for source in suspicious_sources

        if source["risk_score"] >= SOURCE_BLOCK_THRESHOLD
        and not is_protected(source["source_ip"], PROTECTED_NETWORKS)

    ]


    if qualified_sources:

        # Highest-risk source is selected first.

        selected_source = qualified_sources[0]

        selected_source_ip = selected_source["source_ip"]

        firewall_result["source_ip"] = selected_source_ip

        firewall_result["source_risk"] = selected_source["risk_score"]
        firewall_result["source_local_risk"] = selected_source["local_risk"]
        firewall_result["source_cti"] = selected_source["cti"]
        firewall_result["source_reasons"] = selected_source["reasons"]

    else:

        firewall_result["source_ip"] = None

        firewall_result["action"] = "MONITOR"
        firewall_result["decision_note"] = "No unprotected source met the blocking threshold"

        print(
            "\n[INFO] No source IP reached "
            "the blocking threshold."
        )


    return selected_source_ip


# ==================================================
# 8. MAIN LIVE DETECTION LOOP
# ==================================================

try:

    while True:

        print("\n\n==========================================")

        print("          NEW DETECTION WINDOW")

        print("==========================================")


        # ======================================
        # CAPTURE NETWORK TRAFFIC
        # ======================================

        print(
            f"\n[INFO] Capturing traffic for "
            f"{WINDOW_SECONDS} seconds..."
        )

        start_time = datetime.now()

        packets = sniff(
            iface=INTERFACE,
            timeout=WINDOW_SECONDS,
            store=True
        )

        print(
            f"[INFO] Captured {len(packets)} packets."
        )


        # ======================================
        # HANDLE EMPTY CAPTURE WINDOW
        # ======================================

        if len(packets) == 0:

            print(
                "[INFO] No packets captured "
                "during this window."
            )

            print(
                "[INFO] Skipping detection and "
                "firewall decision."
            )
            try:
                empty_window(cti_status=cti_service.status())

            except Exception as error:
                print("[DASHBOARD ERROR]", error)


            continue


        # ======================================
        # FEATURE EXTRACTION
        # ======================================

        # Uses detection/source_analyzer.py

        features = analyze_packets(packets)


        # ======================================
        # SOURCE IP IDENTIFICATION
        # ======================================

        # Uses detection/source_analyzer.py

        suspicious_sources = identify_suspicious_sources(
            features
        )


        # CTI enrichment: asynchronous API lookups; no new model features.
        suspicious_sources = enrich_sources(
            suspicious_sources, cti_service, PROTECTED_NETWORKS
        )

        # ======================================
        # ISOLATION FOREST AI DETECTION
        # ======================================

        # Only the original eight features
        # are passed to the trained model.

        X = pd.DataFrame(
            [
                {
                    feature: features[feature]
                    for feature in FEATURES
                }
            ],
            columns=FEATURES
        )

        prediction = model.predict(X)[0]

        anomaly_score = model.decision_function(X)[0]


        if prediction == 1:

            ai_status = "NORMAL"

        else:

            ai_status = "ANOMALY"


        ai_result = {

            "status": ai_status,

            "anomaly_score": float(anomaly_score)

        }


        # ======================================
        # ATTACK ANALYZER
        # ======================================

        attack_result = analyze_attack(
            features
        )

        # Additional heuristic classification for common attack patterns.
        # This does not alter the existing risk-engine calculations.
        attack_classification = classify_attack_type(features)


        # ======================================
        # RISK ENGINE
        # ======================================

        risk_result = calculate_risk(
            ai_result,
            attack_result,
            cti_source_risk=corroborated_risk(suspicious_sources)
        )


        # ======================================
        # FIREWALL DECISION ENGINE
        # ======================================

        firewall_result = make_firewall_decision(
            risk_result,
            attack_result
        )


        # ======================================
        # SELECT SUSPICIOUS SOURCE IP
        # ======================================

        selected_source_ip = select_blocking_source(
            firewall_result,
            suspicious_sources
        )


        # ======================================
        # DISPLAY TRAFFIC FEATURES
        # ======================================

        display_traffic_features(
            features
        )


        # ======================================
        # DISPLAY SOURCE ANALYSIS
        # ======================================

        display_source_analysis(
            features,
            suspicious_sources
        )


        # ======================================
        # DISPLAY AI DETECTION RESULT
        # ======================================

        print("\n========== AI DETECTION ==========")

        print(
            f"Status        : {ai_status}"
        )

        print(
            f"Anomaly Score : {anomaly_score:.4f}"
        )


        # ======================================
        # DISPLAY ATTACK ANALYSIS
        # ======================================

        print("\n========== ATTACK ANALYSIS (EXISTING RULE ENGINE) ==========")

        print(
            f"Attack Type : "
            f"{attack_result['attack_type']}"
        )

        display_attack_classification(attack_classification)

        print(
            f"Attack Risk : "
            f"{attack_result['risk_score']}"
        )

        if attack_result.get("reasons"):

            print("\nDetection Reasons:")

            for reason in attack_result["reasons"]:

                print(f" - {reason}")

        else:

            print("[INFO] No known attack indicators.")


        # ======================================
        # DISPLAY RISK ENGINE RESULT
        # ======================================

        print("\n========== RISK ENGINE ==========")

        print(
            f"Risk Score : "
            f"{risk_result['risk_score']}"
        )

        print(
            f"Severity   : "
            f"{risk_result['severity']}"
        )


        # ======================================
        # DISPLAY FIREWALL DECISION
        # ======================================

        print("\n========== FIREWALL DECISION ==========")

        print(
            f"Action      : "
            f"{firewall_result['action']}"
        )

        print(
            f"Window Time : "
            f"{start_time.strftime('%H:%M:%S')}"
        )


        # ======================================
        # DISPLAY SELECTED BLOCKING TARGET
        # ======================================

        print("\n========== SELECTED BLOCKING TARGET ==========")

        if selected_source_ip:

            print(
                f"Source IP : {selected_source_ip}"
            )

            print(
                f"Source Risk : "
                f"{firewall_result['source_risk']}"
            )

        else:

            print(
                "No qualified source IP for blocking."
            )


        # ======================================
        # EXECUTE FIREWALL ACTION
        # ======================================

        print("\n========== FIREWALL EXECUTION ==========")

        execution_result = execute_action(
            firewall_result
        )

        # Send the existing heuristic classification to the dashboard.
        # The original attack_result remains unchanged for the risk engine.
        dashboard_attack_result = dict(attack_result)
        dashboard_attack_result["attack_type"] = (
            attack_classification["attack_type"]
            if attack_classification["attack_type"] != "NORMAL / UNKNOWN"
            else "Unknown"
        )
        dashboard_attack_result["reasons"] = attack_classification.get(
            "reasons", []
        )
        dashboard_attack_result["confidence"] = attack_classification.get(
            "confidence", "Not available"
        )

        update_dashboard(
            ai_status,
            float(anomaly_score),
            dashboard_attack_result,
            risk_result,
            firewall_result,
            selected_source_ip,
            execution_result,
            features=features,
            packet_count=len(packets),
            cti_status=cti_service.status(),
            cti_sources=suspicious_sources
        )


        # ======================================
        # DETECTION CYCLE COMPLETED
        # ======================================

        print(
            "\n[INFO] Detection cycle completed."
        )

        print("------------------------------------------")


# ==================================================
# 9. STOP DETECTOR
# ==================================================

except KeyboardInterrupt:

    print(
        "\n\n[INFO] AI Firewall stopped by user."
    )


except Exception as error:

    print(
        "\n[ERROR] Live Detection Failed!"
    )

    print(
        f"Reason: {error}"
    )

    raise

