
#  Live Packet Capture via Scapy

import socket
import threading
import time
import logging
import requests as http_requests   # renamed to avoid shadowing Scapy namespace

from scapy.all import sniff, wrpcap, IP, IPv6,DNS,DNSQR

logger = logging.getLogger(__name__)

# Default capture window in seconds 
DEFAULT_DURATION = 10


# Resolve the hostname from the URL to all associated IP addresses.
def _resolve_ips(url: str) -> set:
    hostname = url.replace("https://", "").replace("http://", "").split("/")[0]

    try:
        # getaddrinfo returns (family, type, proto, canonname, sockaddr) tuples
        records = socket.getaddrinfo(hostname, None)
        # sockaddr is (ip, port) for IPv4 or (ip, port, flow, scope) for IPv6
        ips = {rec[4][0] for rec in records}
        logger.info("Resolved %s → %s", hostname, ips)
        return ips,hostname

    except socket.gaierror as exc:
        raise ValueError(
            f"Could not resolve hostname '{hostname}'. "
            f"Please check the URL and your internet connection. ({exc})"
        ) from exc


def _packet_filter(ips: set,domain):
    def _filter(pkt):
        # Check IPv4 layer
        if pkt.haslayer(DNS) and pkt.getlayer(DNS).qr == 0:  # qr=0 means it's a Query
        # Check the Question Record (DNSQR)
            query_name = pkt.getlayer(DNSQR).qname.decode("utf-8")
            if domain in query_name:
                return True
        if pkt.haslayer(IP):
            return pkt[IP].src in ips or pkt[IP].dst in ips
        # Check IPv6 layer
        if pkt.haslayer(IPv6):
            return pkt[IPv6].src in ips or pkt[IPv6].dst in ips
        return False   # Discard non-IP frames (ARP, etc.) for cleaner data
    return _filter


def _visit_url(url: str, delay: float = 1.0):
    
    time.sleep(delay) #The delay gives Scapy's sniff() time to start before the first packet
    try:
        http_requests.get(
            url,
            timeout=8,
            headers={"User-Agent": "Mozilla/5.0 (NetworkFingerprint/1.0)"},
            verify=False   # Ignore TLS cert errors for educational captures
        )
        logger.info("HTTP request to %s completed.", url)
    except Exception as exc:
        # Non-fatal: Scapy may still have captured DNS + handshake packets
        logger.warning("HTTP request warning (non-fatal): %s", exc)


def capture_traffic(url: str, output_path: str, duration: int = DEFAULT_DURATION):
    
    target_ips,domain = _resolve_ips(url)

    # Thread that visits the URL in parallel with sniffing
    visitor_thread = threading.Thread(
        target=_visit_url,
        args=(url,),
        daemon=True   # Thread dies automatically if main process exits
    )
    visitor_thread.start()

    logger.info("Sniffing for %d seconds (target IPs: %s) …", duration, target_ips)
  
    packets = sniff(
        lfilter=_packet_filter(target_ips,domain),
        timeout=duration,
        store=1
    )

    logger.info("Capture finished: %d packets captured.", len(packets))

    
    # extract.py will read this file with Scapy's rdpcap()
    wrpcap(output_path, packets)
    logger.info("Packets written to %s", output_path)

    visitor_thread.join(timeout=2)   # Give visitor thread a moment to finish
