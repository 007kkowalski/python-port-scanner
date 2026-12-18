import socket  # Needed to connect to ports
import csv  # Needed to save results to a spreadsheet/csv
import argparse  # Lets us type flags like -s and -e in the terminal
from concurrent.futures import ThreadPoolExecutor, as_completed  # Runs lots of checks at once instead of one by one
from datetime import datetime  # Just to print what time the scan started

# Quick list of common ports so the output shows names instead of just numbers
COMMON_SERVICES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
}


def grab_banner(sock):
    # Try to ask the open port what software/service it is running
    try:
        sock.settimeout(1.0)  # Dont wait more than 1 second
        # Send a basic web request in case it is a website
        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        # Read the reply and turn it into normal text
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if banner:
            # Only keep the first line so it looks neat in the terminal
            return banner.splitlines()[0][:80]
    except Exception:
        # Some services just ignore us or dont send a banner, so skip it
        pass
    return "No banner"


def scan_port(target_ip, port, timeout=1.0):
    # Check if one single port is open
    try:
        # Make an IPv4 TCP connection (using 'with' closes it automatically after)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)  # Wait 1 sec max
            # connect_ex gives back 0 if the port is open
            result = sock.connect_ex((target_ip, port))
            if result == 0:
                # Match the port number to our list, or say Unknown
                service = COMMON_SERVICES.get(port, "Unknown")
                # Try to get the service banner
                banner = grab_banner(sock)
                # Pack the details together to print/save later
                return {
                    "port": port,
                    "status": "OPEN",
                    "service": service,
                    "banner": banner,
                }
    except Exception:
        # If something weird happens on one port, keep going
        pass
    return None  # Port is closed


def export_to_csv(results, filename):
    # Open a new csv file and write our results into it
    with open(filename, mode="w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file, fieldnames=["port", "status", "service", "banner"]
        )
        writer.writeheader()  # Top row titles
        writer.writerows(results)  # Actual port data
    print(f"\n[+] Results exported to {filename}")


def main():
    # Setup terminal flags so we dont have to change the code every time we run it
    parser = argparse.ArgumentParser(
        description="Multi-Threaded TCP Port Scanner (Authorized targets only)"
    )
    parser.add_argument(
        "target", help="Target IP address or hostname (e.g., 127.0.0.1)"
    )
    parser.add_argument(
        "-s", "--start", type=int, default=1, help="Start port (default: 1)"
    )
    parser.add_argument(
        "-e", "--end", type=int, default=1024, help="End port (default: 1024)"
    )
    parser.add_argument(
        "-t", "--threads", type=int, default=100, help="Number of threads (default: 100)"
    )
    parser.add_argument(
        "-o", "--output", help="Optional CSV output filename (e.g., results.csv)"
    )
    args = parser.parse_args()

    # Turn a website name into an IP address
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[-] Error: Could not resolve hostname '{args.target}'")
        return

    # Print scan info at the top
    print("=" * 60)
    print(f"Target:      {args.target} ({target_ip})")
    print(f"Port Range:  {args.start}-{args.end}")
    print(f"Threads:     {args.threads}")
    print(f"Start Time:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    open_ports = []  # Where we store the open ports we find
    ports = range(args.start, args.end + 1)  # +1 because range stops one short

    # Run many port checks at the same time so it doesnt take forever
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        # Send every port to be scanned in the background
        future_to_port = {
            executor.submit(scan_port, target_ip, port): port for port in ports
        }
        # Print each result as soon as it finishes
        for future in as_completed(future_to_port):
            res = future.result()
            if res:
                open_ports.append(res)
                print(
                    f"[OPEN] Port {res['port']:<5} | Service: {res['service']:<12} | Banner: {res['banner']}"
                )

    # Put the ports in order from lowest to highest (threads finish out of order)
    open_ports.sort(key=lambda x: x["port"])

    print("=" * 60)
    print(f"Scan complete. Found {len(open_ports)} open port(s).")
    print("=" * 60)

    # Save to csv if the user added -o and we actually found open ports
    if args.output and open_ports:
        export_to_csv(open_ports, args.output)


# Only run main() when we run this file directly
if __name__ == "__main__":
    main()