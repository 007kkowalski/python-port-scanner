Multi-Threaded Python Port Scanner
A lightweight, multi-threaded TCP port scanner built using only Python's standard library (socket, concurrent.futures, argparse, csv). Designed for practicing networking fundamentals and testing authorized targets like localhost or home lab VMs.

Features
Multi-threaded scanning using ThreadPoolExecutor for fast port discovery
Common service mapping (SSH, HTTP, HTTPS, RPC, SMB, MySQL, RDP, etc.)
Basic banner grabbing on open TCP ports
CSV export to save scan results for later review
Zero external dependencies (standard library only)

Usage
python scanner.py <target> [-s START_PORT] [-e END_PORT] [-t THREADS] [-o OUTPUT.csv]


Options
-h, --help — Show the help menu
-s, --start — Start port (default: 1)
-e, --end — End port (default: 1024)
-t, --threads — Number of threads (default: 100)
-o, --output — Optional CSV output filename

Example
python scanner.py 127.0.0.1 -s 1 -e 1024 -o scan_results.csv


Sample Output
Target:      127.0.0.1 (127.0.0.1)
Port Range:  1-1024
Threads:     100
============================================================
[OPEN] Port 135   | Service: RPC          | Banner: No banner
[OPEN] Port 445   | Service: SMB          | Banner: No banner
============================================================