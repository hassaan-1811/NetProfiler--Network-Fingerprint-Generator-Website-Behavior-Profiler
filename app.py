"""
app.py - Main Flask Application Entry Point
============================================
This is the central hub of the Network Fingerprint Generator. It:
  1. Exposes REST API endpoints the frontend calls via AJAX (FR-1, FR-6)
  2. Coordinates all backend modules (capture, extract, fingerprint, classify)
  3. Returns structured JSON to drive the dark-themed UI and Chart.js charts

"""

import os
import json
import logging
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS  # Allow cross-origin requests from the browser

# Import our custom pipeline modules
from capture import capture_traffic         
from extract import extract_features        
from fingerprint import build_fingerprint   
from classify import classify_behavior      

# ---------------------------------------------------------------------------
# Flask app setup
# ---------------------------------------------------------------------------
app = Flask(
    __name__,
    static_folder="frontend",   # Serve HTML/CSS/JS from the "frontend/" directory
    static_url_path=""
)
CORS(app)  # Enable CORS so the browser JS can call our API without policy errors

# Configure Python's built-in logger so everything is visible in terminal
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Directory for temporary pcap files 
# ---------------------------------------------------------------------------
PCAP_DIR = "pcap_temp"
os.makedirs(PCAP_DIR, exist_ok=True)   

 
# ---------------------------------------------------------------------------
# Route: Serve the single-page frontend (index.html)
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory("frontend", "index.html")


# ---------------------------------------------------------------------------
# Route: /api/analyze  — Single-URL fingerprint  
# ---------------------------------------------------------------------------
@app.route("/api/analyze", methods=["POST"])
def analyze():

    # Parse and validate incoming JSON --------------------------------
    data = request.get_json(force=True, silent=True)
    if not data or "url" not in data:
        # Human-readable error (NFR-1)
        return jsonify({"error": "Please provide a valid URL in the request body."}), 400

    url = data["url"].strip()
    logger.info("Analyze request received for URL: %s", url)

    # Run the capture + analysis pipeline -----------------------
    try:
        result = _run_pipeline(url, label="primary")
        logger.info("Fingerprint generated successfully for %s", url)
        return jsonify(result), 200

    except ValueError as ve:
        # Raised by capture.py when the URL is unreachable or DNS fails
        logger.warning("ValueError for %s: %s", url, ve)
        return jsonify({"error": str(ve)}), 422

    except Exception as exc:
        # Catch-all for unexpected failures — log the full traceback server-side
        logger.exception("Unexpected error while analyzing %s", url)
        return jsonify({"error": f"Analysis failed: {str(exc)}"}), 500


# ---------------------------------------------------------------------------
# Route: /api/compare  — Side-by-side dual-URL comparison
# ---------------------------------------------------------------------------
@app.route("/api/compare", methods=["POST"])
def compare():
   
    data = request.get_json(force=True, silent=True)
    if not data or "url1" not in data or "url2" not in data:
        return jsonify({"error": "Please supply both url1 and url2."}), 400

    url1 = data["url1"].strip()
    url2 = data["url2"].strip()
    logger.info("Compare request: '%s'  vs  '%s'", url1, url2)

    try:
        fp1 = _run_pipeline(url1, label="site1")
        fp2 = _run_pipeline(url2, label="site2")

        # Build the diff object the frontend uses for color-coded comparison cards
        diff = _build_diff(fp1, fp2)

        return jsonify({"fingerprint1": fp1, "fingerprint2": fp2, "diff": diff}), 200

    except ValueError as ve:
        logger.warning("ValueError during compare: %s", ve)
        return jsonify({"error": str(ve)}), 422

    except Exception as exc:
        logger.exception("Unexpected error during compare")
        return jsonify({"error": f"Comparison failed: {str(exc)}"}), 500


# ---------------------------------------------------------------------------
#   Helpers
# ---------------------------------------------------------------------------
def _run_pipeline(url: str, label: str = "capture") -> dict:

    pcap_path = os.path.join(PCAP_DIR, f"{label}.pcap")

    # Capture 
    logger.info("[%s] Stage 1: Starting packet capture …", label)
    capture_traffic(url, pcap_path, duration=10)
    logger.info("[%s] Stage 1: Capture complete → %s", label, pcap_path)

    # Feature extraction
    logger.info("[%s] Stage 2: Extracting features …", label)
    features = extract_features(pcap_path, url)
    logger.info("[%s] Stage 2: %d packets found", label, features.get("total_packets", 0))

    # Fingerprint assembly
    logger.info("[%s] Stage 3: Building fingerprint …", label)
    fingerprint = build_fingerprint(url, features)

    # Behavior classification
    logger.info("[%s] Stage 4: Classifying behavior …", label)
    fingerprint = classify_behavior(fingerprint)

    return fingerprint


# ---------------------------------------------------------------------------
#   Helper
# ---------------------------------------------------------------------------
def _build_diff(fp1: dict, fp2: dict) -> dict:
    # The frontend maps winner → CSS classes (green for lower, red for higher).
    metrics = ["total_bytes", "total_packets", "mean_packet_size",
               "max_packet_size", "unique_ips"]
    diff = {}

    for key in metrics:
        v1 = fp1.get(key, 0) or 0
        v2 = fp2.get(key, 0) or 0
        # Lower is 'better' 
        if v1 < v2:
            winner = "site1"
        elif v2 < v1:
            winner = "site2"
        else:
            winner = "tie"
        diff[key] = {"value1": v1, "value2": v2, "winner": winner}

    # Also compare behavior labels (qualitative, no winner)
    diff["behavior_label"] = {
        "value1": fp1.get("behavior_label", "Unknown"),
        "value2": fp2.get("behavior_label", "Unknown")
    }
    return diff


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # host="0.0.0.0" makes the server accessible from any machine on the network
    app.run(host="0.0.0.0", port=5000, debug=False)
