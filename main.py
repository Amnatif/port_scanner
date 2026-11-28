import argparse 
import socket 
import sys 
from concurrent.futures import ThreadPoolExecutor, as_completed 
from datetime import datetime
import json


# Most interesting ports for a quick default scan
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
] # CONSTANT

def create_socket(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return socket.socket(family, socket.SOCK_STREAM)

def parse_ports(port_arg):
    ports = []
    for part in port_arg.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-', 1)
            start = int(start)
            end = int(end)
            if start > end:
                raise ValueError("Invalid port range")
            if not ((1 <= start <= 65535) and (1 <= end <= 65535)):
                raise ValueError("Ports must be 1-65535")
            ports.extend(range(start, end + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid port: {port}")
            ports.append(port)
    return sorted(set(ports))

def get_service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"

def grab_banner(sock):
    try:
        sock.settimeout(2)
        banner = sock.recv(1024)
        return ''.join(
            c for c in banner.decode(
                'utf-8',
                errors='replace'
            )
            if c.isprintable()
        ).strip()
    except Exception:
        return ""

def scan_port(host, port, timeout, banner_grab):
    try:
        with create_socket(host) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                service = get_service_name(port)
                banner = grab_banner(sock) if banner_grab else ""
                return (port, True, service, banner)
    except socket.error:
         return (port, False, "", "")
    return (port, False, "", "")

def resolve_host(host):
    try:
        for result in socket.getaddrinfo(host, None, socket.AF_INET):
            return result[4][0]

        info = socket.getaddrinfo(host, None)
        return info[0][4][0]

    except socket.gaierror as e:
        print(f"[!] Cannot resolve '{host}': {e}")
        sys.exit(1)
        
    # try:
    #     info = socket.getaddrinfo(host, None)
    #     return info[0][4][0]
    # except socket.gaierror as e:
    #     print(f"[!] Cannot resolve '{host}': {e}")
    #     sys.exit(1)

def save_results(open_ports, output_file, host, ip):
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(f"Port Scan Report\n")
        f.write(f"Target : {host} ({ip})\n")
        f.write(f"Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("-" * 55 + "\n")
        for port, service, banner in open_ports:
            line = f"{port}/tcp\topen\t{service}"
            if banner:
                line += f"\t{banner.splitlines()[0][:60]}"
            f.write(line + "\n")
    print(f"\n[*] Results saved to: {output_file}")  

def save_json_results(open_ports, output_file, host, ip):
    report = {"target": host, "ip": ip, "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"open_ports": []}
    for port, service, banner in open_ports:
        report["open_ports"].append({"port": port, "service": service,"banner": banner})
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4, ensure_ascii=False)
    print(f"[*] JSON saved to {output_file}") 

def print_scan_info(host, ip, ports_desc, threads, timeout, grab):
    print(f"  Target  : {host} ({ip})")
    print(f"  Ports   : {ports_desc}")
    print(f"  Threads : {threads}")
    print(f"  Timeout : {timeout}s  |  Banners: {'on' if grab else 'off'}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {'─' * 55}\n")


######################################################################

def main():
    start_time = datetime.now()
    parser = argparse.ArgumentParser(
        description = "Python Port Scanner - TCP Connect Scan", 
        formatter_class = argparse.RawTextHelpFormatter,
        epilog = (
            "Examples:\n"
            "  Common ports:    python3 port_scanner.py -H 192.168.1.1\n"
            "  Port range:      python3 port_scanner.py -H 192.168.1.1 -p 1-1000\n"
            "  Specific ports:  python3 port_scanner.py -H 192.168.1.1 -p 22,80,443,8080\n"
            "  Mixed:           python3 port_scanner.py -H 192.168.1.1 -p 22,80,100-200\n"
            "  With banners:    python3 port_scanner.py -H 192.168.1.1 -p 1-1000 -b\n"
            "  Full scan:       python3 port_scanner.py -H 192.168.1.1 -p 1-65535 -t 200\n"
            "  Save output:     python3 port_scanner.py -H 192.168.1.1 -p 1-1000 -o scan.txt\n"
        ),
    )
    parser.add_argument("-H", "--host", required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports", default="common", help="Ports: range (1-1000), list (22,80), or 'common' (default)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads (default: 100)")
    parser.add_argument("-T", "--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("-b", "--banner", action="store_true", help="Grab service banners")
    parser.add_argument("-o", "--output", help="Save results to file")
    parser.add_argument("--authorized", action="store_true", help="Confirm you have permission to scan the target")
    parser.add_argument("--json", metavar="FILE", help="Save results as JSON")

    args = parser.parse_args()

    ip = resolve_host(args.host)
    
    if args.timeout <= 0:
        print("[!] Timeout must be greater than 0")
        sys.exit(1)
    
    if args.threads < 1:
        print("[!] Thread count must be at least 1")
        sys.exit(1)

    if args.threads > 500:
        print("[!] Maximum thread count is 500")
        sys.exit(1)

    if args.ports == "common":
        ports = COMMON_PORTS
        ports_desc = f"common ({len(COMMON_PORTS)} ports)"
    else:
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            print(f"[!] {e}")
            sys.exit(1)
        ports_desc = f"{len(ports)} port(s)"
    
    if not args.authorized:
        print("[!] Scan cancelled. Only scan systems you own or have explicit permission to test.")
        sys.exit(1)

    print_scan_info(args.host, ip, ports_desc, args.threads, args.timeout, args.banner)

    open_ports = []
    closed_ports = 0
    

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(scan_port, ip, port, args.timeout, args.banner): port
            for port in ports
        }
        for future in as_completed(futures):
            try:
                port, is_open, service, banner = future.result()
            except Exception as e:
                print(f"[!] Worker error: {e}")
                continue
            if is_open:
                line = f"  [+] {port:<6}/tcp  open    {service:<12}"
                if banner:
                    safe_banner = "".join(c for c in banner if c.isprintable() and c not in '\r\n\t').strip()
                    line += f"  | {safe_banner.splitlines()[0][:55]}"

                print(line)
                open_ports.append((port, service, banner))
            else:
                closed_ports += 1

    open_ports.sort(key=lambda x: x[0])

    print(f"\n  {'─' * 55}")
    print(f"  [*] {len(open_ports)} open port(s) found on {args.host}")
    print(f"[*] Open Ports   : {len(open_ports)}")
    print(f"[*] Closed Ports : {closed_ports}")
    print(f"[*] Total Ports  : {len(ports)}")
    print(f"  [*] Finished: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    if args.output:
        save_results(open_ports, args.output, args.host, ip)
    if args.json:
        save_json_results(open_ports, args.json, args.host, ip)
    
    print(f"\n[*] {len(open_ports)}/{len(ports)} "
          f"ports open")
    elapsed = (datetime.now() - start_time).total_seconds()
    print(f"Scan Time: {elapsed:.2f}s")

    


if __name__ == "__main__":
    main()