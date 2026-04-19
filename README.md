# NetScan — Network Security Scanner & Firewall Visualizer

---

## Project Overview

A full-stack desktop/web-based network security tool that allows users to:

1. **Scan** a local network or specific IP address to identify open ports, services, and versions
2. **Simulate** firewall rules and see how they impact traffic visually
3. **Visualize** traffic flow through a real-time SVG diagram

---

## Tech Stack

| Layer     | Technology                                    |
|-----------|-----------------------------------------------|
| Frontend  | HTML5 · CSS3 (custom vars) · Vanilla JS (ES6) |
| Backend   | Python · Flask · python-nmap · Scapy          |
| Scanning  | Nmap (via python-nmap wrapper)                |
| Diagrams  | Inline SVG (dynamically generated)            |

---

## Project Structure

```
network-scanner/
├── app.py            ← Flask backend (API server)
├── index.html        ← Frontend (single-page app)
├── requirements.txt  ← Python dependencies
└── README.md
```

---

## Setup & Installation

### Prerequisites
- Python 3.8+
- **Nmap** must be installed on the OS:
  - **Linux/macOS**: `sudo apt install nmap` or `brew install nmap`
  - **Windows**: Download from https://nmap.org/download.html

### Step 1 — Install Python dependencies
```bash
pip install -r requirements.txt
```

### Step 2 — Run the server
```bash
python app.py
```

The server starts at `http://localhost:5000`

### Step 3 — Open in browser
Navigate to `http://localhost:5000`

> **Note:** Some scan types (TCP SYN, UDP) require root/administrator privileges:
> - Linux/macOS: `sudo python app.py`
> - Windows: Run terminal as Administrator

---

## Features Implemented

### ✅ Core Requirements

#### 1. User Interface (Frontend)
- [x] Input field for target IP or hostname
- [x] Dropdown for scan type (TCP SYN, UDP, Full Connect, Version Detection, Ping Sweep)
- [x] Scan results table: IP · Port · Service · Status · Version
- [x] Firewall rule creation form: action / IP / port / protocol / direction
- [x] Visual SVG flow diagram of traffic blocked/allowed by rules

#### 2. Scanning Engine (Backend)
- [x] Uses `python-nmap` (Nmap Python wrapper)
- [x] Supports TCP Full Connect, TCP SYN, UDP, Version Detection, Ping scans
- [x] Asynchronous background scanning with status polling
- [x] Parses and presents scan output in structured JSON format
- [x] Custom port range support

#### 3. Firewall Simulation Logic
- [x] Allow/Deny rule creation with IP, port, protocol, direction
- [x] Priority-based rule chain evaluation (first match wins)
- [x] Single-packet and bulk traffic simulation
- [x] Visual diagram showing packet journey through firewall
- [x] Default-allow policy when no rule matches

---

## API Endpoints

| Method | Endpoint                        | Description                     |
|--------|---------------------------------|---------------------------------|
| POST   | `/api/scan/start`               | Start a new scan (async)        |
| GET    | `/api/scan/status/<job_id>`     | Poll scan progress/results      |
| GET    | `/api/firewall/rules`           | List all firewall rules         |
| POST   | `/api/firewall/rules`           | Add a new rule                  |
| DELETE | `/api/firewall/rules/<id>`      | Delete a rule by ID             |
| POST   | `/api/firewall/simulate`        | Simulate traffic against rules  |
| POST   | `/api/firewall/rules/reorder`   | Reorder rules (priority)        |
| POST   | `/api/resolve`                  | Resolve hostname to IP          |

---

## Example Usage

### Scanning
```
Target: 192.168.1.0/24
Scan Type: Full Connect (TCP)
Port Range: 1-1024
→ Returns all hosts + open ports in the subnet
```

### Firewall Rules
```
Rule 1: DENY   TCP  *:23       (Block Telnet)
Rule 2: ALLOW  TCP  *:80       (Allow HTTP)
Rule 3: DENY   *    10.0.0.5:* (Block suspicious IP)
```

### Traffic Simulation (Bulk JSON)
```json
[
  {"ip": "10.0.0.1", "port": 22, "protocol": "tcp", "direction": "inbound"},
  {"ip": "10.0.0.5", "port": 80, "protocol": "tcp", "direction": "inbound"}
]
```

---

## Demo Mode

The frontend includes a **built-in mock scan** that runs automatically when the backend is not available. This allows you to demo all UI features (scanning, firewall rules, simulation, diagrams) without needing Nmap installed.

---

## Security Note

This tool is intended for **educational and authorized use only**. Always ensure you have explicit permission before scanning any network or host.
