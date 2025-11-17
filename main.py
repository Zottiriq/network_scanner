import os
import sys
import re
import netifaces
import subprocess
import socket
from datetime import datetime
from scapy.all import ARP, Ether, srp
from concurrent.futures import ThreadPoolExecutor
from PyQt5 import QtWidgets, QtCore, QtGui

SCAN_INTERVAL_MINUTES_DEFAULT = 60
NMAP_TIMEOUT_SECONDS = 60
NMAP_ARGS = ["-sV", "-T5"]
previous_devices = set()


def base_day_folder():
    daystamp = datetime.now().strftime("%Y-%m-%d")
    base = os.path.join("Scans", daystamp)
    os.makedirs(base, exist_ok=True)
    return base


def make_output_folder_for_ip(ip):
    base = base_day_folder()
    ip_folder = os.path.join(base, ip)
    os.makedirs(ip_folder, exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    scan_folder = os.path.join(ip_folder, f"scan_of-{timestamp}")
    os.makedirs(scan_folder, exist_ok=True)
    return scan_folder


def netmask_to_cidr(netmask):
    if not netmask:
        return None
    parts = netmask.split(".")
    return sum(bin(int(p)).count("1") for p in parts)


def make_network_address(ip, netmask):
    cidr = netmask_to_cidr(netmask)
    if cidr is None:
        return None
    parts = ip.split(".")
    parts[-1] = "0"
    return f"{'.'.join(parts)}/{cidr}"


def make_name_safe(unsafe_ip_name):
    return unsafe_ip_name.replace("/", "_")


def run_nmap_on_ip(ip, output_file, log):
    try:
        cmd = ["nmap"] + NMAP_ARGS + [ip]
        log(f"Running Nmap: {' '.join(cmd)}")
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=NMAP_TIMEOUT_SECONDS)
        with open(output_file, "a", encoding="utf-8") as f:
            f.write(proc.stdout or "")
            if proc.stderr:
                f.write(proc.stderr + "\n")
        log(f"Nmap finished: {ip}")
    except Exception as e:
        log(f"Nmap error: {e}")


def scan_interface(iface, ip, netmask, log_callback):
    global previous_devices
    target = make_network_address(ip, netmask)
    if not target:
        log_callback(f"{iface}: netmask missing or invalid. Skipped.")
        return []

    safe_folder_name = make_name_safe(make_network_address(ip, netmask))
    scan_folder = make_output_folder_for_ip(safe_folder_name)
    output_file = os.path.join(scan_folder, f"{safe_folder_name}.txt")

    def log(text):
        print(text)
        with open(output_file, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {text}\n")
        log_callback(text)

    log(f"{iface}: -> target: {target} | {netmask}")
    arp = ARP(pdst=target)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp

    try:
        result = srp(packet, timeout=3, verbose=0)[0]
    except Exception as e:
        log(f"ARP error: {e}")
        return []

    clients = []
    for _, received in result:
        ip_addr = received.psrc
        mac_addr = received.hwsrc
        try:
            name = socket.gethostbyaddr(ip_addr)[0]
        except Exception:
            name = "unknown"
        clients.append({"ip": ip_addr, "mac": mac_addr, "hostname": name})

    log("Devices:")
    log("IP" + " " * 16 + "MAC" + " " * 22 + "HOSTNAME")
    for c in clients:
        log("{:16}  {:20}  {}".format(c["ip"], c["mac"], c["hostname"]))

    current_devices = {c["ip"] for c in clients}
    new = current_devices - previous_devices
    gone = previous_devices - current_devices
    if new:
        log(f"New devices: {', '.join(new)}")
    if gone:
        log(f"Left devices: {', '.join(gone)}")
    previous_devices = current_devices

    with ThreadPoolExecutor(max_workers=4) as executor:
        for c in clients:
            ip_found = c["ip"]
            if ip_found.endswith(".1"):
                log(f"{ip_found} skipped (router).")
                continue
            executor.submit(run_nmap_on_ip, ip_found, output_file, log)

    log_callback(f"UPDATE_TABLE:{clients}")
    return clients


class ManualScanThread(QtCore.QThread):
    log_signal = QtCore.pyqtSignal(str)

    def __init__(self, selections):
        super().__init__()
        self._selections = selections

    def run(self):
        for iface, ip, netmask in self._selections:
            scan_interface(iface, ip, netmask, lambda s: self.log_signal.emit(s))
        self.log_signal.emit("Manual scan completed.")


class ScannerThread(QtCore.QThread):
    log_signal = QtCore.pyqtSignal(str)
    finished_signal = QtCore.pyqtSignal()

    def __init__(self, selections, interval_minutes):
        super().__init__()
        self._selections = selections
        self._interval = max(1, int(interval_minutes))
        self._running = True

    def stop(self):
        self._running = False

    def run(self):
        while self._running:
            start_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.log_signal.emit(f"=== Scan started: {start_ts} ===")
            for iface, ip, netmask in self._selections:
                scan_interface(iface, ip, netmask, lambda s: self.log_signal.emit(s))
            self.log_signal.emit(f"All selected interfaces scanned. Next scan in {self._interval} min.")
            for _ in range(self._interval * 60):
                if not self._running:
                    break
                self.msleep(1000)
        self.finished_signal.emit()


class MainWindow(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Broadcast Network Scanner")
        self.resize(900, 650)

        self.setStyleSheet("""
            QWidget { font-family: Segoe UI, Arial; font-size: 10pt; color: #222; }
            QPushButton {
                color: white; border: none; padding: 6px 14px; border-radius: 4px;
            }
            QPushButton#start_btn { background-color: #28a745; }
            QPushButton#stop_btn { background-color: #dc3545; }
            QPushButton#scan_now_btn { background-color: #007bff; }
            QPushButton:hover { opacity: 0.85; }
            QTextEdit, QTableWidget {
                background-color: #f3f3f3; font-family: Consolas, monospace;
                font-size: 9pt; border: 1px solid #ccc; border-radius: 4px;
            }
        """)

        main_layout = QtWidgets.QVBoxLayout(self)

        # Interface list
        iface_card = QtWidgets.QFrame()
        iface_layout = QtWidgets.QVBoxLayout(iface_card)
        iface_label = QtWidgets.QLabel("Network Interfaces")
        iface_label.setStyleSheet("font-weight: bold; font-size: 11pt;")
        iface_layout.addWidget(iface_label)
        self.iface_layout = QtWidgets.QVBoxLayout()
        iface_layout.addLayout(self.iface_layout)
        main_layout.addWidget(iface_card)

        # Control bar
        control_card = QtWidgets.QFrame()
        control_layout = QtWidgets.QHBoxLayout(control_card)
        self.interval_spin = QtWidgets.QSpinBox()
        self.interval_spin.setRange(1, 1440)
        self.interval_spin.setValue(SCAN_INTERVAL_MINUTES_DEFAULT)
        self.start_btn = QtWidgets.QPushButton("Start")
        self.start_btn.setObjectName("start_btn")
        self.stop_btn = QtWidgets.QPushButton("Stop")
        self.stop_btn.setObjectName("stop_btn")
        self.scan_now_btn = QtWidgets.QPushButton("Scan Now")
        self.scan_now_btn.setObjectName("scan_now_btn")
        self.stop_btn.setEnabled(False)
        control_layout.addWidget(QtWidgets.QLabel("Interval (min):"))
        control_layout.addWidget(self.interval_spin)
        control_layout.addStretch()
        for b in [self.start_btn, self.stop_btn, self.scan_now_btn]:
            control_layout.addWidget(b)
        main_layout.addWidget(control_card)

        # Tabs
        self.tabs = QtWidgets.QTabWidget()
        main_layout.addWidget(self.tabs)

        # Log tab
        self.log_text = QtWidgets.QTextEdit()
        self.log_text.setReadOnly(True)
        self.tabs.addTab(self.log_text, "Log Output")

        # Network Summary tab
        summary_tab = QtWidgets.QWidget()
        vbox = QtWidgets.QVBoxLayout(summary_tab)

        self.table = QtWidgets.QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Show", "IP Address", "MAC Address", "Hostname"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        vbox.addWidget(self.table)

        self.port_box = QtWidgets.QTextEdit()
        self.port_box.setReadOnly(True)
        self.port_box.setPlaceholderText("Click 'Show' to view open ports for an IP.")
        vbox.addWidget(self.port_box)

        self.tabs.addTab(summary_tab, "Network Summary")

        self._checkboxes = []
        self._scanner_thread = None
        self.populate_interfaces()
        self.start_btn.clicked.connect(self.start_scheduler)
        self.stop_btn.clicked.connect(self.stop_scheduler)
        self.scan_now_btn.clicked.connect(self.scan_now)

    # ---------- UI helpers ----------

    def populate_interfaces(self):
        for cb in getattr(self, "_checkboxes", []):
            cb.deleteLater()
        self._checkboxes = []
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET not in addrs:
                continue
            for ip_info in addrs[netifaces.AF_INET]:
                ip = ip_info.get("addr")
                netmask = ip_info.get("netmask")
                broadcast = ip_info.get("broadcast", "")
                if not ip or ip.startswith("127."):
                    continue
                net_range = make_network_address(ip, netmask) or f"{ip}/{netmask_to_cidr(netmask)}"
                label = f"{iface}: {net_range} | {netmask} (broadcast: {broadcast})"
                cb = QtWidgets.QCheckBox(label)
                cb.iface, cb.ip, cb.netmask = iface, ip, netmask
                self.iface_layout.addWidget(cb)
                self._checkboxes.append(cb)
        if not self._checkboxes:
            self.iface_layout.addWidget(QtWidgets.QLabel("No suitable interfaces found."))

    def selected_interfaces(self):
        return [(cb.iface, cb.ip, cb.netmask) for cb in self._checkboxes if cb.isChecked()]

    def _show_no_selection_warning(self):
        msg = QtWidgets.QMessageBox(self)
        msg.setIcon(QtWidgets.QMessageBox.Warning)
        msg.setWindowTitle("No Selection")
        msg.setText("Please select one or more interfaces to scan.")
        msg.setStandardButtons(QtWidgets.QMessageBox.Ok)
        ok_btn = msg.button(QtWidgets.QMessageBox.Ok)
        ok_btn.setStyleSheet(
            "background-color: #dc3545; color: white; font-weight: bold; padding: 4px 10px; border-radius: 4px;"
        )
        msg.exec_()

    def update_table(self, clients):
        self.table.setRowCount(0)
        for c in clients:
            row = self.table.rowCount()
            self.table.insertRow(row)
            btn = QtWidgets.QPushButton("🔍")
            btn.clicked.connect(lambda _, ip=c["ip"]: self.show_ports_for_ip(ip))
            self.table.setCellWidget(row, 0, btn)
            self.table.setItem(row, 1, QtWidgets.QTableWidgetItem(c["ip"]))
            self.table.setItem(row, 2, QtWidgets.QTableWidgetItem(c["mac"]))
            self.table.setItem(row, 3, QtWidgets.QTableWidgetItem(c["hostname"]))

    def _extract_open_ports_for_ip(self, ip: str, text: str):
        lines = text.splitlines()
        blocks, cur = [], []
        match_ip = False
        hdr = re.compile(r"^Nmap scan report for (.+)$")
        ip_paren = re.compile(r".*\((\d{1,3}(?:\.\d{1,3}){3})\).*")

        def flush():
            nonlocal cur, match_ip
            if cur and match_ip:
                blocks.append("\n".join(cur))
            cur = []

        for ln in lines:
            m = hdr.match(ln)
            if m:
                flush()
                target = m.group(1).strip()
                m2 = ip_paren.match(target)
                header_ip = m2.group(1) if m2 else target
                match_ip = (header_ip == ip)
                cur = [ln]
            else:
                cur.append(ln)
        flush()

        port_re = re.compile(r"^\s*\d+/(tcp|udp)\s+open\s+.+", re.IGNORECASE)
        out = []
        for b in blocks:
            for ln in b.splitlines():
                if port_re.match(ln):
                    out.append(ln.strip())
        return out

    def show_ports_for_ip(self, ip):
        today = datetime.now().strftime("%Y-%m-%d")
        scan_dir = os.path.join("Scans", today)
        open_ports = []
        if os.path.exists(scan_dir):
            for root, _, files in os.walk(scan_dir):
                for f in files:
                    if f.endswith(".txt"):
                        with open(os.path.join(root, f), "r", encoding="utf-8", errors="ignore") as fh:
                            txt = fh.read()
                        open_ports.extend(self._extract_open_ports_for_ip(ip, txt))
        self.port_box.setPlainText(
            "\n".join(sorted(set(open_ports))) if open_ports else f"No open ports found or no record for {ip}."
        )

    def append_log(self, text):
        ts = datetime.now().strftime("%H:%M:%S")
        if isinstance(text, str) and text.startswith("UPDATE_TABLE:"):
            import ast
            try:
                clients = ast.literal_eval(text.split(":", 1)[1])
                self.update_table(clients)
            except Exception:
                pass
            return
        self.log_text.append(f"[{ts}] {text}")

    # ---------- scheduler controls ----------

    def start_scheduler(self):
        sels = self.selected_interfaces()
        if not sels:
            self._show_no_selection_warning()
            return
        interval = self.interval_spin.value()
        self._scanner_thread = ScannerThread(sels, interval)
        self._scanner_thread.log_signal.connect(self.append_log)
        self._scanner_thread.finished_signal.connect(self.on_thread_finished)
        self._scanner_thread.start()
        self.append_log("Scheduler started.")
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

    def stop_scheduler(self):
        if self._scanner_thread:
            self._scanner_thread.stop()
            self.append_log("Stop requested.")
            self.stop_btn.setEnabled(False)

    def on_thread_finished(self):
        self.append_log("Scheduler stopped.")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._scanner_thread = None

    # ---------- manual scan (no freeze) ----------
    def scan_now(self):
        sels = self.selected_interfaces()
        if not sels:
            self._show_no_selection_warning()
            return
        self.append_log("Manual scan started.")
        self._manual_thread = ManualScanThread(sels)
        self._manual_thread.log_signal.connect(self.append_log)
        self._manual_thread.start()


def main():
    app = QtWidgets.QApplication(sys.argv)
    w = MainWindow()
    w.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
