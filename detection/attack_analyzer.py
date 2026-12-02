"""
Attack analysis module for the Self-Adaptive Firewall.

This module receives the aggregate features produced by
detection/source_analyzer.py and applies rule-based attack indicators.

It deliberately does not capture packets or perform source-IP extraction.
"""

# Existing project thresholds
PORT_SCAN_UNIQUE_PORTS = 15
HIGH_SYN_THRESHOLD = 20
HIGH_PACKET_RATE = 50


def _safe_number(features, key, default=0):
    """Read a numeric feature safely."""
    value = features.get(key, default)

    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def analyze_attack(features):
    """
    Analyze one detection window and return the attack assessment.

    Expected input keys:
        unique_destination_ports
        tcp_syn_count
        packets_per_second

    Returns:
        {
            "attack_type": str,
            "risk_score": int,
            "reasons": list[str]
        }

    Risk rules retained from the project's earlier implementation:
        - 15 or more unique destination ports: +40
        - 20 or more TCP SYN packets: +25
        - 50 or more packets per second: +25

    The score is capped at 100.
    """

    if not isinstance(features, dict):
        raise TypeError(
            "analyze_attack() expects a dictionary of extracted traffic features."
        )

    unique_destination_ports = int(
        _safe_number(features, "unique_destination_ports")
    )
    tcp_syn_count = int(
        _safe_number(features, "tcp_syn_count")
    )
    packets_per_second = _safe_number(
        features, "packets_per_second"
    )

    risk_score = 0
    reasons = []

    # Indicator 1: scanning many destination ports.
    if unique_destination_ports >= PORT_SCAN_UNIQUE_PORTS:
        risk_score += 40
        reasons.append(
            f"Many destination ports ({unique_destination_ports})"
        )

    # Indicator 2: high TCP SYN activity.
    if tcp_syn_count >= HIGH_SYN_THRESHOLD:
        risk_score += 25
        reasons.append(
            f"High TCP SYN activity ({tcp_syn_count} SYN packets)"
        )

    # Indicator 3: high aggregate packet rate.
    if packets_per_second >= HIGH_PACKET_RATE:
        risk_score += 25
        reasons.append(
            f"High packet rate ({packets_per_second:.2f} packets/sec)"
        )

    risk_score = min(risk_score, 100)

    # Preserve the existing attack-type classification rules.
    if (
        unique_destination_ports >= PORT_SCAN_UNIQUE_PORTS
        and tcp_syn_count >= HIGH_SYN_THRESHOLD
    ):
        attack_type = "Possible Port Scan"

    elif packets_per_second >= HIGH_PACKET_RATE:
        attack_type = "Traffic Spike"

    else:
        attack_type = "Unknown"

    return {
        "attack_type": attack_type,
        "risk_score": risk_score,
        "reasons": reasons
    }
