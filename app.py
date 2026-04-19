"""
Network Security Scanner & Firewall Visualizer
Backend: Python Flask + python-nmap + scapy
"""

from flask import Flask, request, jsonify, send_from_directory
import nmap
import socket
import json
import os
import threading
import time
from datetime import datetime

app = Flask(__name__, static_folder='.')

# ─── In-memory scan results store ────────────────────────────────────────────
scan_results = {}
scan_status  = {}   # job_id -> 'running' | 'done' | 'error'

# ─── Firewall rules store ─────────────────────────────────────────────────────
firewall_rules = []   # list of rule dicts


# ══════════════════════════════════════════════════════════════════════════════
# SCANNING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def run_scan(job_id: str, target: str, scan_type: str, port_range: str):
    """Background thread: run nmap scan and store results."""
    nm = nmap.PortScanner()
    scan_status[job_id] = 'running'
    try:
        # Map scan_type to nmap arguments
        args_map = {
            'tcp_syn'     : '-sS',
            'udp'         : '-sU',
            'full_connect': '-sT',
            'version'     : '-sV',
            'ping'        : '-sn',
        }
        nmap_args = args_map.get(scan_type, '-sT')
        ports = port_range if port_range else '1-1024'

        # For UDP we need root; fall back gracefully
        if scan_type == 'udp':
            nmap_args = '-sU --open'

        nm.scan(hosts=target, ports=ports, arguments=nmap_args)

        hosts = []
        for host in nm.all_hosts():
            host_info = {
                'ip'       : host,
                'hostname' : nm[host].hostname() or host,
                'state'    : nm[host].state(),
                'ports'    : [],
            }
            for proto in nm[host].all_protocols():
                port_list = nm[host][proto].keys()
                for port in sorted(port_list):
                    info = nm[host][proto][port]
                    host_info['ports'].append({
                        'port'    : port,
                        'protocol': proto,
                        'state'   : info['state'],
                        'service' : info.get('name', ''),
                        'version' : info.get('version', ''),
                        'product' : info.get('product', ''),
                    })
            hosts.append(host_info)

        scan_results[job_id] = {
            'timestamp': datetime.utcnow().isoformat(),
            'target'   : target,
            'scan_type': scan_type,
            'hosts'    : hosts,
        }
        scan_status[job_id] = 'done'
    except Exception as exc:
        scan_results[job_id] = {'error': str(exc)}
        scan_status[job_id]  = 'error'


# ══════════════════════════════════════════════════════════════════════════════
# FIREWALL ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def evaluate_traffic(traffic: dict) -> dict:
    """
    Simulate firewall against a traffic dict:
      {ip, port, protocol, direction}
    Returns {action, matched_rule, reason}
    """
    # Default: allow
    default_action = 'allow'

    for idx, rule in enumerate(firewall_rules):
        # Match IP
        ip_match = (rule['ip'] == '*') or (rule['ip'] == traffic['ip'])
        # Match port
        port_match = (str(rule['port']) == '*') or (str(rule['port']) == str(traffic['port']))
        # Match protocol
        proto_match = (rule['protocol'] == 'any') or (rule['protocol'].lower() == traffic['protocol'].lower())
        # Match direction
        dir_match = (rule['direction'] == 'both') or (rule['direction'] == traffic['direction'])

        if ip_match and port_match and proto_match and dir_match:
            return {
                'action'      : rule['action'],
                'matched_rule': idx,
                'rule'        : rule,
                'reason'      : f"Matched rule #{idx + 1}: {rule['action'].upper()} {rule['protocol']} {rule['ip']}:{rule['port']}",
            }

    return {
        'action'      : default_action,
        'matched_rule': None,
        'rule'        : None,
        'reason'      : 'No rule matched – default ALLOW',
    }


# ══════════════════════════════════════════════════════════════════════════════
# API ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return send_from_directory('.', 'index.html')


@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    data       = request.json or {}
    target     = data.get('target', '127.0.0.1')
    scan_type  = data.get('scan_type', 'full_connect')
    port_range = data.get('port_range', '1-1024')

    job_id = f"scan_{int(time.time()*1000)}"
    t = threading.Thread(target=run_scan, args=(job_id, target, scan_type, port_range), daemon=True)
    t.start()
    return jsonify({'job_id': job_id, 'status': 'started'})


@app.route('/api/scan/status/<job_id>')
def scan_status_route(job_id):
    status = scan_status.get(job_id, 'unknown')
    result = scan_results.get(job_id)
    return jsonify({'job_id': job_id, 'status': status, 'result': result})


@app.route('/api/firewall/rules', methods=['GET'])
def get_rules():
    return jsonify({'rules': firewall_rules})


@app.route('/api/firewall/rules', methods=['POST'])
def add_rule():
    rule = request.json or {}
    required = ['action', 'ip', 'port', 'protocol', 'direction']
    for field in required:
        if field not in rule:
            return jsonify({'error': f'Missing field: {field}'}), 400
    rule['id']        = int(time.time() * 1000)
    rule['created_at'] = datetime.utcnow().isoformat()
    firewall_rules.append(rule)
    return jsonify({'rule': rule, 'total_rules': len(firewall_rules)})


@app.route('/api/firewall/rules/<int:rule_id>', methods=['DELETE'])
def delete_rule(rule_id):
    global firewall_rules
    firewall_rules = [r for r in firewall_rules if r.get('id') != rule_id]
    return jsonify({'status': 'deleted', 'total_rules': len(firewall_rules)})


@app.route('/api/firewall/simulate', methods=['POST'])
def simulate_traffic():
    """Simulate a packet through the firewall rules."""
    traffic_list = request.json.get('traffic', [])
    if not traffic_list:
        # Single packet
        traffic_list = [request.json]

    results = []
    for pkt in traffic_list:
        result = evaluate_traffic(pkt)
        result['packet'] = pkt
        results.append(result)

    return jsonify({'results': results})


@app.route('/api/firewall/rules/reorder', methods=['POST'])
def reorder_rules():
    """Reorder rules by providing new list of rule ids."""
    new_order = request.json.get('order', [])
    rule_map  = {r['id']: r for r in firewall_rules}
    reordered = [rule_map[rid] for rid in new_order if rid in rule_map]
    firewall_rules.clear()
    firewall_rules.extend(reordered)
    return jsonify({'status': 'reordered', 'rules': firewall_rules})


@app.route('/api/resolve', methods=['POST'])
def resolve_hostname():
    hostname = (request.json or {}).get('hostname', '')
    try:
        ip = socket.gethostbyname(hostname)
        return jsonify({'ip': ip, 'hostname': hostname})
    except Exception as e:
        return jsonify({'error': str(e)}), 400


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
