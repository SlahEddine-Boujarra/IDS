from flask import Flask, render_template, request, jsonify
import socket, logging, threading, queue, re, os
from datetime import datetime
from collections import defaultdict
from sklearn.ensemble import IsolationForest
import numpy as np
from scapy.all import sniff, IP, TCP

# Ensure logs folder exists
os.makedirs('logs', exist_ok=True)

# ---------------- IDS ----------------

class PacketCapture:
    def __init__(self):
        self.packet_queue = queue.Queue()
        self.stop_capture = threading.Event()

    def packet_callback(self, packet):
        if IP in packet and TCP in packet:
            self.packet_queue.put(packet)

    def start_capture(self, interface="Wi-Fi"):
        def capture_thread():
            sniff(iface=interface, prn=self.packet_callback, store=0, stop_filter=lambda _: self.stop_capture.is_set())
        self.capture_thread = threading.Thread(target=capture_thread)
        self.capture_thread.start()

    def stop(self):
        self.stop_capture.set()
        self.capture_thread.join()

class TrafficAnalyzer:
    def __init__(self):
        self.flow_stats = defaultdict(lambda: {'packet_count': 0, 'byte_count': 0, 'start_time': None, 'last_time': None})

    def analyze_packet(self, packet):
        if IP in packet and TCP in packet:
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst
            port_src = packet[TCP].sport
            port_dst = packet[TCP].dport
            flow_key = (ip_src, ip_dst, port_src, port_dst)
            stats = self.flow_stats[flow_key]
            stats['packet_count'] += 1
            stats['byte_count'] += len(packet)
            current_time = packet.time
            if not stats['start_time']:
                stats['start_time'] = current_time
            stats['last_time'] = current_time
            return self.extract_features(packet, stats)

    def extract_features(self, packet, stats):
        duration = stats['last_time'] - stats['start_time']
        if duration == 0: duration = 1.0
        return {
            'packet_size': len(packet),
            'flow_duration': duration,
            'packet_rate': stats['packet_count'] / duration,
            'byte_rate': stats['byte_count'] / duration,
            'tcp_flags': packet[TCP].flags,
            'window_size': packet[TCP].window
        }

class DetectionEngine:
    def __init__(self):
        self.anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
        self.signature_rules = self.load_signature_rules()
        self._fit_dummy()

    def load_signature_rules(self):
        return {
            'syn_flood': {'condition': lambda f: f['tcp_flags']==2 and f['packet_rate']>100},
            'port_scan': {'condition': lambda f: f['packet_size']<100 and f['packet_rate']>50}
        }

    def _fit_dummy(self):
        # Dummy normal traffic to avoid NotFittedError
        X_dummy = np.array([[100, 10, 1000], [150, 20, 2000], [80, 5, 500]])
        self.anomaly_detector.fit(X_dummy)

    def detect_threats(self, features):
        threats = []
        for rule_name, rule in self.signature_rules.items():
            if rule['condition'](features):
                threats.append({'type': 'signature', 'rule': rule_name, 'confidence': 1.0})

        feature_vector = np.array([[features['packet_size'], features['packet_rate'], features['byte_rate']]])
        anomaly_score = self.anomaly_detector.score_samples(feature_vector)[0]
        if anomaly_score < -0.5:
            threats.append({'type': 'anomaly', 'score': anomaly_score, 'confidence': min(1.0, abs(anomaly_score))})
        return threats

class AlertSystem:
    def __init__(self, log_file="logs/ids_alerts.log"):
        self.logger = logging.getLogger("IDS_Alerts")
        self.logger.setLevel(logging.INFO)
        handler = logging.FileHandler(log_file)
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)

    def generate_alert(self, threat, packet_info):
        alert = {
            'timestamp': datetime.now().isoformat(),
            'threat_type': threat['type'],
            'source_ip': packet_info.get('source_ip'),
            'destination_ip': packet_info.get('destination_ip'),
            'confidence': threat.get('confidence', 0.0),
            'details': threat
        }
        self.logger.warning(alert)

class IntrusionDetectionSystem(threading.Thread):
    def __init__(self, interface="Wi-Fi"):
        super().__init__()
        self.packet_capture = PacketCapture()
        self.traffic_analyzer = TrafficAnalyzer()
        self.detection_engine = DetectionEngine()
        self.alert_system = AlertSystem()
        self.interface = interface
        self.daemon = True

    def run(self):
        self.packet_capture.start_capture(self.interface)
        while True:
            try:
                packet = self.packet_capture.packet_queue.get(timeout=1)
                features = self.traffic_analyzer.analyze_packet(packet)
                if features:
                    threats = self.detection_engine.detect_threats(features)
                    for threat in threats:
                        packet_info = {'source_ip': packet[IP].src, 'destination_ip': packet[IP].dst}
                        self.alert_system.generate_alert(threat, packet_info)
            except queue.Empty:
                continue

# ---------------- FLASK ----------------

app = Flask(__name__)
logging.basicConfig(filename='logs/scan.log', level=logging.INFO, format='%(asctime)s - %(message)s')

def is_valid_ip(ip):
    return re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", ip) is not None

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except:
        return False

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json()
    ip = data.get('ip_range', '').strip()
    if not ip or not is_valid_ip(ip):
        return jsonify({"error": "Invalid IP"}), 400

    open_ports = []
    logging.info(f"Scanning {ip}, ports 1-1000")
    for port in range(1, 1001):
        if scan_port(ip, port):
            open_ports.append(port)
            logging.info(f"OPEN - {ip}:{port}")
    return jsonify({"ip": ip, "open_ports": open_ports})

@app.route('/logs')
def view_logs():
    try:
        with open('logs/scan.log', 'r') as f:
            content = f.read()
    except Exception as e:
        content = f"Error reading scan log: {e}"
    return jsonify({"logs": content})

@app.route('/ids_alerts')
def ids_alerts():
    try:
        with open('logs/ids_alerts.log', 'r') as f:
            content = f.read()
    except Exception as e:
        content = f"Error reading IDS log: {e}"
    return jsonify({"alerts": content})

# ---------------- START IDS ----------------

if __name__ == '__main__':
    ids = IntrusionDetectionSystem(interface="Wi-Fi")
    ids.start()  # run IDS in background
    app.run(host='0.0.0.0', port=5000, debug=True)
