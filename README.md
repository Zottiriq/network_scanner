Network Scanner GUI

A graphical network scanning tool built with PyQt5, Scapy, and Nmap. It performs ARP-based network discovery, detects newly connected or disconnected devices, and automatically runs Nmap scans to identify open ports. All scan results are logged into timestamped folders for easy review.

Features

ARP-based network discovery

Automatic Nmap port scanning

Detection of new or left devices

Modern GUI with selectable network interfaces

Device summary table (IP, MAC, Hostname)

“Show” button to view open ports for each device

Automatic scheduled scanning (repeat every X minutes)

Per-IP logging with timestamped folders

Skips router IPs (e.g., *.1) to speed up scanning

Requirements

Install dependencies:

pip install -r requirements.txt


Nmap must also be installed on your system:

Windows: https://nmap.org/download.html

Linux: sudo apt install nmap

macOS: brew install nmap

How to Run
python main.py

Project Structure
main.py
requirements.txt
README.md
.gitignore
scans/  (auto-generated on first run)

Notes

ARP scanning may require Administrator / root privileges depending on your OS.

The scans/ folder is automatically created and contains organized logs for each detected IP.

Open-port extraction works directly from saved Nmap output files.

License

MIT License