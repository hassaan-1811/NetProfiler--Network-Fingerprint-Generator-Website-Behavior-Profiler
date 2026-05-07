# NetPrint — Network Fingerprint Generator & Website Behavior Profiler

A web-based educational tool that captures live network traffic when a user
visits a website, analyzes the captured packets, and produces a unique
**network fingerprint** — a compact behavioral profile of how the site communicates.

---

## Repository Structure

```
network-fingerprint/
│
├── app.py              ← Flask entry point; exposes /api/analyze and /api/compare
├── capture.py          ← Stage 1: Scapy-based live packet capture
├── extract.py          ← Stage 2: Feature extraction from .pcap files
├── fingerprint.py      ← Stage 3: Assemble normalized JSON fingerprint
├── classify.py         ← Stage 4: Rule-based behavior labeling
│
├── requirements.txt    ← Python dependencies (pip install -r requirements.txt)
│
├── frontend/
│   └── index.html      ← Complete single-page dark-themed UI (HTML + CSS + JS)
│
├── pcap_temp/          ← Auto-created at runtime; stores temporary .pcap files
│
└── README.md           ← This file
```

### What Goes in Each File — Detailed Explanation

| File | Purpose | Key Libraries |
|------|---------|--------------|
| `app.py` | Flask REST server. Defines `/api/analyze` (single URL) and `/api/compare` (two URLs). Orchestrates the four pipeline stages. | Flask, flask-cors |
| `capture.py` | Resolves the URL hostname to IP addresses. Spawns a background thread that visits the URL via HTTP. Simultaneously runs Scapy's `sniff()` for 10 seconds. Writes captured packets to a `.pcap` file. | Scapy, requests, socket, threading |
| `extract.py` | Reads the `.pcap` file with `rdpcap()`. Iterates every packet to compute protocol breakdown, packet sizes, unique IPs, DNS query names, per-second byte volumes, and inter-arrival times. Returns a feature dict. | Scapy |
| `fingerprint.py` | Normalizes raw protocol counts to percentages (summing to 100%). Identifies the dominant protocol. Assembles the final labeled JSON fingerprint dict. | datetime (stdlib) |
| `classify.py` | Applies rule-based thresholds to the fingerprint to assign one of: *Streaming*, *Social Media*, *Static Content*, *API-Heavy*, or *Unknown*. Adds a `confidence_pct` and `classification_detail`. | (pure Python) |
| `frontend/index.html` | Dark-themed single-page app. Validates URLs in the browser before sending. Calls `/api/analyze` or `/api/compare` via `fetch()`. Renders the Summary Card, Protocol Pie Chart, Packet Size Histogram, and Traffic Timeline using Chart.js. | Chart.js v4 (CDN) |

---

## System Requirements

| Requirement | Detail |
|-------------|--------|
| Python | 3.8 or newer |
| Operating System | Linux (Ubuntu 20.04+ recommended); macOS with root; Windows with Npcap |
| Privileges | **Root / sudo** required for Scapy raw-socket access |
| libpcap | `sudo apt-get install libpcap-dev` on Debian/Ubuntu |

---

## Installation & Setup

### Step 1 — Clone or copy the project

```bash
# If using git:
git clone <your-repo-url>
cd network-fingerprint

# Or just create the directory and place all files inside it.
```


### Step 2 — Install Python dependencies

```bash
pip install -r requirements.txt
```

### Step 3 — Run the Flask server

```bash
# Scapy needs root privileges to open raw network sockets
sudo python app.py
```

You will see:
```
 * Running on http://0.0.0.0:5000
```

### Step 4 — Open the UI

Navigate to **http://localhost:5000** in your browser.

---

## How to Use

### Single URL Analysis
1. Click the **Analyze Single URL** tab (selected by default).
2. Enter a full URL such as `https://example.com`.
3. Click **▶ Analyze**.
4. Wait ~13 seconds (10 s capture + 3 s processing).
5. View the **Fingerprint Summary Card**, **Protocol Pie Chart**,
   **Packet Size Histogram**, and **Traffic Timeline**.

### Side-by-Side Comparison
1. Click the **Compare Two URLs** tab.
2. Enter Site A and Site B URLs.
3. Click **⇌ Compare**.
4. Wait ~25 seconds
5. View both fingerprint cards with **green** (lower) / **red** (higher)
   difference indicators, plus an overlapping timeline chart.
