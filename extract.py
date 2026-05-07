"""
Feature Extraction from .pcap Files
  • Iterate over every packet and compute:
      - Total packet count
      - Protocol breakdown (TCP / UDP / DNS / ICMP / ARP / HTTPS) as raw counts
      - Individual packet sizes in bytes
      - Mean, minimum, and maximum packet size
      - List of unique destination IP addresses
      - DNS query names made during the session
      - Total bytes transferred
      - Per-second byte volumes (used for the Traffic Timeline chart — FR-7)
      - Packet inter-arrival times
"""

import logging
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR

logger = logging.getLogger(__name__)

# HTTPS typically runs on port 443; we identify it by destination/source port
HTTPS_PORT = 443
DNS_PORT   = 53


def extract_features(pcap_path: str, url: str) -> dict:
    try:
        packets = rdpcap(pcap_path)
    except Exception as exc:
        logger.error("Failed to read pcap file '%s': %s", pcap_path, exc)
        # Return a zero-value dict so the rest of the pipeline doesn't crash
        return _empty_features(url)

    total = len(packets)
    logger.info("Loaded %d packets from %s", total, pcap_path)

    if total == 0:
        logger.warning("No packets captured — returning empty feature set.")
        return _empty_features(url)

    sizes           = []          # Byte length of each packet
    timestamps      = []          # Scapy timestamp for each packet (float, UNIX epoch)
    dest_ips        = set()       # Unique destination IP addresses (FR-3 item 5)
    dns_queries     = []          # DNS hostnames queried during the session (FR-3 item 6)
    per_second_bytes = {}         # { second_bucket: total_bytes }  for timeline chart

    proto_counts = {
        "TCP":   0,
        "UDP":   0,
        "DNS":   0,
        "ICMP":  0,
        "ARP":   0,
        "HTTPS": 0,
        "Other": 0,
    }

    # -------------------------------------------------------------------------
    #packet-iteration loop 
    # -------------------------------------------------------------------------
    capture_start = float(packets[0].time)   # Timestamp of first packet

    for pkt in packets:
        pkt_len = len(pkt)          # Total byte length including all headers
        pkt_time = float(pkt.time)  # Scapy stores time as a Decimal/float

        sizes.append(pkt_len)
        timestamps.append(pkt_time)

        # --- Destination IP tracking -----------------------------------------
        if pkt.haslayer(IP):
            dest_ips.add(pkt[IP].dst)
        elif pkt.haslayer(IPv6):
            dest_ips.add(pkt[IPv6].dst)

        # --- Protocol classification -----------------------------------------
        # Order matters: check most-specific before generic (DNS is UDP-based)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            proto_counts["DNS"] += 1
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                if qname and qname not in dns_queries:
                    dns_queries.append(qname)
            except Exception:
                pass  

        elif pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            src_port = pkt[TCP].sport
            if dst_port == HTTPS_PORT or src_port == HTTPS_PORT:
                proto_counts["HTTPS"] += 1  # Separate counter for HTTPS (TLS over TCP)
            else:
                proto_counts["TCP"] += 1

        elif pkt.haslayer(UDP):
            dst_port = pkt[UDP].dport
            if dst_port == DNS_PORT or pkt[UDP].sport == DNS_PORT:
                proto_counts["DNS"] += 1    # DNS over UDP (before DNS layer check)
            else:
                proto_counts["UDP"] += 1

        elif pkt.haslayer(ICMP):
            proto_counts["ICMP"] += 1

        elif pkt.haslayer(ARP):
            proto_counts["ARP"] += 1

        else:
            proto_counts["Other"] += 1

        second_bucket = int(pkt_time - capture_start)
        per_second_bytes[second_bucket] = per_second_bytes.get(second_bucket, 0) + pkt_len

    # -------------------------------------------------------------------------
    # Aggregate statistics  
    # -------------------------------------------------------------------------
    total_bytes = sum(sizes)
    mean_size   = total_bytes / total if total > 0 else 0
    min_size    = min(sizes) if sizes else 0
    max_size    = max(sizes) if sizes else 0

    # Inter-arrival times: 
    inter_arrival_times = []
    for i in range(1, len(timestamps)):
        iat = timestamps[i] - timestamps[i - 1]
        inter_arrival_times.append(round(iat * 1000, 3))   # Convert to milliseconds

    mean_iat = (sum(inter_arrival_times) / len(inter_arrival_times)
                if inter_arrival_times else 0.0)

    # Build the ordered timeline: fill missing seconds with 0 bytes
    max_second = max(per_second_bytes.keys()) if per_second_bytes else 0
    timeline = [per_second_bytes.get(s, 0) for s in range(max_second + 1)]

    # Packet size histogram buckets for the Packet Size Histogram chart 
    histogram = _build_histogram(sizes)

    logger.info(
        "Features extracted: %d packets, %d bytes, %d unique IPs, protocols=%s",
        total, total_bytes, len(dest_ips), proto_counts
    )
    
    return {
        "url":                  url,
        "total_packets":        total,
        "total_bytes":          total_bytes,
        "mean_packet_size":     round(mean_size, 2),
        "min_packet_size":      min_size,
        "max_packet_size":      max_size,
        "protocol_counts":      proto_counts,    # Raw counts; fingerprint.py converts to %
        "unique_ips":           len(dest_ips),
        "dest_ip_list":         list(dest_ips),
        "dns_queries":          dns_queries,
        "packet_sizes":         sizes,           # Full list — used for histogram
        "inter_arrival_times":  inter_arrival_times,
        "mean_iat_ms":          round(mean_iat, 3),
        "timeline_bytes":       timeline,        # Per-second byte totals for Chart.js
        "histogram":            histogram,       # Pre-bucketed for Chart.js bar chart
    }


# ---------------------------------------------------------------------------
# Helper: build the packet-size histogram 
# ---------------------------------------------------------------------------
def _build_histogram(sizes: list) -> dict:
    """
    Group packet sizes into four buckets as specified in FR-7:
      0–100 bytes     → tiny (DNS, ACKs, keep-alives)
      101–500 bytes   → small (HTTP headers, control frames)
      501–1000 bytes  → medium
      1001–1500 bytes → large (data payloads; Ethernet MTU is ~1500 bytes)
      1500+ bytes     → oversized (jumbo frames, loopback captures)

    Returns a dict mapping bucket label → count.
    """
    buckets = {
        "0-100":    0,
        "101-500":  0,
        "501-1000": 0,
        "1001-1500":0,
        "1500+":    0,
    }
    for s in sizes:
        if s <= 100:
            buckets["0-100"] += 1
        elif s <= 500:
            buckets["101-500"] += 1
        elif s <= 1000:
            buckets["501-1000"] += 1
        elif s <= 1500:
            buckets["1001-1500"] += 1
        else:
            buckets["1500+"] += 1
    return buckets


# ---------------------------------------------------------------------------
# Helper: zero-value feature dict returned when capture fails
# ---------------------------------------------------------------------------
def _empty_features(url: str) -> dict:
    
    return {
        "url":                  url,
        "total_packets":        0,
        "total_bytes":          0,
        "mean_packet_size":     0,
        "min_packet_size":      0,
        "max_packet_size":      0,
        "protocol_counts":      {k: 0 for k in ["TCP","UDP","DNS","ICMP","ARP","HTTPS","Other"]},
        "unique_ips":           0,
        "dest_ip_list":         [],
        "dns_queries":          [],
        "packet_sizes":         [],
        "inter_arrival_times":  [],
        "mean_iat_ms":          0,
        "timeline_bytes":       [],
        "histogram":            {"0-100":0,"101-500":0,"501-1000":0,"1001-1500":0,"1500+":0},
    }
