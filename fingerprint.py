"""
Assemble the Structured JSON Fingerprint

"""

import datetime
import logging

logger = logging.getLogger(__name__)


def build_fingerprint(url: str, features: dict) -> dict:
    """
    Convert the raw feature dict from extract.py into a normalized fingerprint.
    """
    # -------------------------------------------------------------------------
    #  Normalize protocol counts to percentages  
    # -------------------------------------------------------------------------
    raw_counts = features.get("protocol_counts", {})
    total_protocol_packets = sum(raw_counts.values())

    if total_protocol_packets > 0:
        protocol_distribution = {
            proto: round((count / total_protocol_packets) * 100, 1)
            for proto, count in raw_counts.items()
            if count > 0    # Omit protocols with zero packets (cleaner pie chart)
        }
    else:
        # Fallback when no packets were captured — avoid division by zero
        protocol_distribution = {"Unknown": 100.0}

    # Ensure percentages sum exactly to 100 % by adjusting the largest entry
    # for any floating-point rounding error (tiny but matters for pie chart)
    total_pct = sum(protocol_distribution.values())
    if protocol_distribution and abs(total_pct - 100.0) > 0.01:
        largest_key = max(protocol_distribution, key=protocol_distribution.get)
        protocol_distribution[largest_key] += round(100.0 - total_pct, 1)

    top_protocol = (
        max(protocol_distribution, key=protocol_distribution.get)
        if protocol_distribution else "Unknown"
    )

    # -------------------------------------------------------------------------
    # Step 3 — Capture timestamp (ISO-8601 so JavaScript can parse it)
    # -------------------------------------------------------------------------
    capture_timestamp = datetime.datetime.utcnow().isoformat() + "Z"

    # -------------------------------------------------------------------------
    # Step 4 — Assemble the fingerprint dict 
    # -------------------------------------------------------------------------
    fingerprint = {
        # Identification
        "site_url":               url,
        "capture_timestamp":      capture_timestamp,

        # Volume metrics
        "total_packets":          features.get("total_packets", 0),
        "total_bytes":            features.get("total_bytes", 0),

        # Packet-size statistics
        "mean_packet_size":       features.get("mean_packet_size", 0),
        "min_packet_size":        features.get("min_packet_size", 0),
        "max_packet_size":        features.get("max_packet_size", 0),

        # Protocol information
        "top_protocol":           top_protocol,
        "protocol_distribution":  protocol_distribution,  # { name: pct% }

        # Host contact information
        "unique_ips":             features.get("unique_ips", 0),
        "dest_ip_list":           features.get("dest_ip_list", []),
        "dns_queries":            features.get("dns_queries", []),

        # Timing metrics
        "mean_iat_ms":            features.get("mean_iat_ms", 0),

        # Chart data (FR-7)
        "timeline_bytes":         features.get("timeline_bytes", []),
        "histogram":              features.get("histogram", {}),

        # Filled in by classify.py in Stage 4
        "behavior_label":         "Pending",
        "confidence_pct":         0,
    }

    logger.info(
        "Fingerprint built for %s | top_protocol=%s | %d unique IPs | %d bytes",
        url, top_protocol, fingerprint["unique_ips"], fingerprint["total_bytes"]
    )

    return fingerprint
