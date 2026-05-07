"""
 Rule-Based Traffic Classification

  • Apply a hierarchy of simple rule-based checks to assign one of five
    behavior labels as specified in FR-5:
        "Streaming"    — high volume, large packets, mostly TCP/HTTPS
        "Social Media" — frequent small packets, many unique IPs, mixed protocols
        "Static Content" — low packet count, short session, minimal DNS
        "API-Heavy"    — tiny packets, rapid exchanges, HTTPS dominant
        "Unknown"      — does not clearly match any pattern

"""

import logging

logger = logging.getLogger(__name__)

THRESHOLDS = {
    # Streaming: large sustained data transfer
    "streaming_min_bytes":      300_000,   # > 300 KB in 10 s → bandwidth-heavy
    "streaming_min_mean_pkt":   800,       # mean packet size > 800 bytes
    "streaming_min_tcp_https":  60,        # TCP + HTTPS together > 60 % of traffic

    # Social Media: chatty, many endpoints, mixed protocols
    "social_max_mean_pkt":      600,       # small-ish packets (lots of API calls)
    "social_min_unique_ips":    5,         # contacts many servers (CDNs, APIs)
    "social_min_dns":           4,         # frequent DNS queries

    # Static Content: quiet, single-server, few DNS lookups
    "static_max_packets":       200,       # small number of packets
    "static_max_unique_ips":    3,         # only one or two servers
    "static_max_dns":           3,         # minimal DNS churn

    # API-Heavy: tiny JSON payloads, HTTPS dominant, rapid back-and-forth
    "api_max_mean_pkt":         300,       # very small mean packet size
    "api_min_https_pct":        70,        # HTTPS > 70 % of all traffic
    "api_min_packets":          50,        # but still many round-trips
}


def classify_behavior(fingerprint: dict) -> dict:
    """
    Apply rule-based classification to assign a behavior label.

    Parameters
    ----------
    fingerprint : Dict produced by fingerprint.py (FR-4 schema)

    Returns
    -------
    The same dict with 'behavior_label' and 'confidence_pct' populated.
    """
    # Extract the values we'll compare against thresholds
    total_bytes    = fingerprint.get("total_bytes", 0)
    total_packets  = fingerprint.get("total_packets", 0)
    mean_pkt       = fingerprint.get("mean_packet_size", 0)
    unique_ips     = fingerprint.get("unique_ips", 0)
    dns_count      = len(fingerprint.get("dns_queries", []))
    proto_dist     = fingerprint.get("protocol_distribution", {})

    # Convenience: pull individual protocol percentages (default 0 if absent)
    tcp_pct    = proto_dist.get("TCP",   0)
    https_pct  = proto_dist.get("HTTPS", 0)
    udp_pct    = proto_dist.get("UDP",   0)
    dns_pct    = proto_dist.get("DNS",   0)

    tcp_https_combined = tcp_pct + https_pct   # Both carry bulk data

    # -------------------------------------------------------------------------
    # Evaluate each label's rules and count how many are satisfied.
    # Confidence = (rules_met / total_rules_for_label) * 100
    # -------------------------------------------------------------------------
    scores = {}

    # ---- Streaming ----------------------------------------------------------
    streaming_rules = [
        total_bytes    >= THRESHOLDS["streaming_min_bytes"],
        mean_pkt       >= THRESHOLDS["streaming_min_mean_pkt"],
        tcp_https_combined >= THRESHOLDS["streaming_min_tcp_https"],
    ]
    scores["Streaming"] = sum(streaming_rules), len(streaming_rules)

    # ---- Social Media -------------------------------------------------------
    social_rules = [
        mean_pkt   <= THRESHOLDS["social_max_mean_pkt"],
        unique_ips >= THRESHOLDS["social_min_unique_ips"],
        dns_count  >= THRESHOLDS["social_min_dns"],
        (tcp_pct + https_pct + udp_pct) > 40,   # Mixed protocols
    ]
    scores["Social Media"] = sum(social_rules), len(social_rules)

    # ---- Static Content -----------------------------------------------------
    static_rules = [
        total_packets <= THRESHOLDS["static_max_packets"],
        unique_ips    <= THRESHOLDS["static_max_unique_ips"],
        dns_count     <= THRESHOLDS["static_max_dns"],
        mean_pkt      > 200,   # Static files tend to be reasonably sized
    ]
    scores["Static Content"] = sum(static_rules), len(static_rules)

    # ---- API-Heavy ----------------------------------------------------------
    api_rules = [
        mean_pkt      <= THRESHOLDS["api_max_mean_pkt"],
        https_pct     >= THRESHOLDS["api_min_https_pct"],
        total_packets >= THRESHOLDS["api_min_packets"],
        dns_count     >= 2,   # Multiple distinct API endpoints
    ]
    scores["API-Heavy"] = sum(api_rules), len(api_rules)

    # -------------------------------------------------------------------------
    # Pick the label with the highest fraction of rules satisfied
    # -------------------------------------------------------------------------
    best_label      = "Unknown"
    best_fraction   = 0.0
    best_confidence = 0

    for label, (met, total_rules) in scores.items():
        fraction = met / total_rules if total_rules > 0 else 0
        if fraction > best_fraction:
            best_fraction   = fraction
            best_label      = label
            best_confidence = round(fraction * 100)

    # If no label reached at least 50 % of its rules, fall back to "Unknown"
    if best_confidence < 50:
        best_label      = "Unknown"
        best_confidence = 0

    # -------------------------------------------------------------------------
    # Write results back into the fingerprint dict
    # -------------------------------------------------------------------------
    fingerprint["behavior_label"]  = best_label
    fingerprint["confidence_pct"]  = best_confidence

    logger.info(
        "Classification: %s (confidence %d %%) | bytes=%d | mean_pkt=%.1f | "
        "unique_ips=%d | dns=%d | https=%.1f%%",
        best_label, best_confidence, total_bytes, mean_pkt,
        unique_ips, dns_count, https_pct
    )

    # Include a human-readable explanation for the UI tooltip / detail panel
    fingerprint["classification_detail"] = _explain(
        best_label, total_bytes, mean_pkt, unique_ips, dns_count, tcp_https_combined
    )

    return fingerprint


# ---------------------------------------------------------------------------
# Helper: generate a one-sentence human-readable explanation (NFR-1)
# ---------------------------------------------------------------------------
def _explain(label, total_bytes, mean_pkt, unique_ips, dns_count, tcp_https_pct):
    explanations = {
        "Streaming": (
            f"High data volume ({total_bytes:,} bytes) with large average packets "
            f"({mean_pkt:.0f} B) and {tcp_https_pct:.0f}% TCP/HTTPS traffic — "
            "consistent with continuous media streaming."
        ),
        "Social Media": (
            f"Frequent small packets (mean {mean_pkt:.0f} B), {unique_ips} unique servers, "
            f"and {dns_count} DNS queries — typical of social platforms loading mixed content."
        ),
        "Static Content": (
            f"Low packet count with only {unique_ips} server(s) and {dns_count} DNS "
            "queries — matches a simple page serving pre-built assets."
        ),
        "API-Heavy": (
            f"Tiny packets (mean {mean_pkt:.0f} B), {tcp_https_pct:.0f}% encrypted "
            "HTTPS — indicates rapid request-response API communication."
        ),
        "Unknown": (
            "Traffic pattern did not clearly match any predefined category. "
            "This may be a mixed-use or low-traffic site."
        ),
    }
    return explanations.get(label, "No explanation available.")
