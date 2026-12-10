import argparse 
import sys
import socket # allows for network connections and port scanning
from concurrent.futures import ThreadPoolExecutor, as_completed # multi-threading and faster execution
from datetime import datetime
import json


# Most interesting ports for a quick default scan
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 8888,
] # CONSTANT

# creates a socket for a given IP address
def create_socket(ip):
    # check whether ip is IPv4 or IPv6
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    # create a TCP socket with the appropriate address family
    return socket.socket(family, socket.SOCK_STREAM)

# parses the port argument and return a list of ports
def parse_ports(port_arg):
    ports = [] # initialise
    for part in port_arg.split(','):
        # split by commas and remove whitespace
        part = part.strip()
        # mutliple ports then add all ports in that range to the list
        if '-' in part: 
            start, end = part.split('-', 1)
            # convert to integers for range()
            start = int(start)
            end = int(end)
            # range validation
            if start > end:
                raise ValueError("Invalid port range")
            # ensure ports are within valid TCP range
            if not ((1 <= start <= 65535) and (1 <= end <= 65535)):
                raise ValueError("Ports must be 1-65535")
            ports.extend(range(start, end + 1))
        # single port
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid port: {port}")
            ports.append(port)
    # removes duplicates and sorts the list of ports
    return sorted(set(ports))

# gets the service name for a given port
def get_service_name(port):
    try:
        # returns the service name for a given port number
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"

# grabs the banner from a socket connection already connected to an open port
def grab_banner(sock):
    try:
        # wait only 2 secs for banner to be sent and not indefinitely
        sock.settimeout(2)
        # receive up to 1024 bytes from the socket
        banner = sock.recv(1024)
        return ''.join(
            # loops through every char & decodes the bytes using UTF-8 encoding & replaces any invalid bytes with a replacement character
            c for c in banner.decode('utf-8',errors='replace') 
            # removes any weird contrl characters
            if c.isprintable()
        ).strip() # removes whitespace and joins everything together into a single string
    # catches any errors instead of crashing the program and returns an empty string
    except Exception:
        return ""

# creates a TCP socket to connect to a specific port on a target host
def scan_port(host, port, timeout, banner_grab):
    try:
        # refernce to the create_socket function and uses a context manager to ensure the socket is closed after use
        with create_socket(host) as sock:
            sock.settimeout(timeout)
            # connection successful 
            if sock.connect_ex((host, port)) == 0:
                # reference to the get_service_name and grab_banner function
                service = get_service_name(port)
                banner = grab_banner(sock) if banner_grab else ""
                return (port, True, service, banner) # return a tuple
    except socket.error: # any socket related errors
         return (port, False, "", "") # return closed result tuple
    return (port, False, "", "")

# converts hostname into an IP address that sockets can connect to
def resolve_host(host):
    try:
        # attempts to resolve the hostname to an IP address using getaddrinfo
        for result in socket.getaddrinfo(host, None, socket.AF_INET):
            return result[4][0] # extract actual IP address

        # if no IPv4 address is found, try IPv6
        info = socket.getaddrinfo(host, None, socket.AF_INET6)
        return info[0][4][0] # extract first actual IPv6 address
    
    # catches Get Address Info Errors 
    except socket.gaierror as e:
        print(f"[!] Cannot resolve '{host}': {e}")
        sys.exit(1)
        
# saves the results of the scan to a text file
def save_results(open_ports, output_file, host, ip):
    # open file in write mode with UTF-8 encoding to handle any special characters
    with open(output_file, "w", encoding="utf-8") as f:
        # write the header information to the file
        f.write(f"Port Scan Report\n")
        f.write(f"Target : {host} ({ip})\n")
        f.write(f"Date   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write("-" * 55 + "\n") # separator line
        # loop through open ports
        for port, service, banner in open_ports:
            line = f"{port}/tcp\topen\t{service}"
            if banner: # banner handling
                # selects first line and truncates the banner to 60 characters for readability
                line += f"\t{banner.splitlines()[0][:60]}" 
            f.write(line + "\n") # write final line to file
    print(f"\n[*] Results saved to: {output_file}")  

# saves the results of the scan to a JSON file 
def save_json_results(open_ports, output_file, host, ip):
    # create a dictionary to hold the scan results
    report = {"target": host, "ip": ip, "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"open_ports": []}
    # loop through open ports
    for port, service, banner in open_ports:
        # append each open port's details to the "open_ports" list in the report dictionary
        report["open_ports"].append({"port": port, "service": service,"banner": banner})
    # open file in write mode with UTF-8 encoding to handle any special characters
    with open(output_file, "w", encoding="utf-8") as f:
        # convert python objects into JSON text and allow Unicode characters to be written correctly 
        json.dump(report, f, indent=4, ensure_ascii=False)
    print(f"[*] JSON saved to {output_file}") 

# prints the scan information header to the console
def print_scan_info(host, ip, ports_desc, threads, timeout, grab):
    print(f"  Target  : {host} ({ip})")
    print(f"  Ports   : {ports_desc}")
    print(f"  Threads : {threads}")
    print(f"  Timeout : {timeout}s  |  Banners: {'on' if grab else 'off'}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {'─' * 55}\n")


######################################################################

def main():
    # record start time for scan duration calculation
    start_time = datetime.now()
    # set up command-line argument parsing
    parser = argparse.ArgumentParser(
        description = "Python Port Scanner - TCP Connect Scan", 
        formatter_class = argparse.RawTextHelpFormatter, # preserve spacing and line breaks 
        epilog = ( # text shown after the help message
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
    
    # define command-line arguments for the port scanner
    parser.add_argument("-H", "--host", required=True, help="Target IP or hostname")
    parser.add_argument("-p", "--ports", default="common", help="Ports: range (1-1000), list (22,80), or 'common' (default)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads (default: 100)")
    parser.add_argument("-T", "--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")
    parser.add_argument("-b", "--banner", action="store_true", help="Grab service banners")
    parser.add_argument("-o", "--output", help="Save results to file")
    parser.add_argument("--authorized", action="store_true", help="Confirm you have permission to scan the target")
    parser.add_argument("--json", metavar="FILE", help="Save results as JSON")

    # creates an object that holds the parsed command-line arguments and their values
    args = parser.parse_args()

    # resolve the target host to an IP address
    ip = resolve_host(args.host) 
    
    # validate the arguments provided by the user and exit if any are invalid
    if args.timeout <= 0:
        print("[!] Timeout must be greater than 0")
        sys.exit(1)
        
    if args.threads < 1:
        print("[!] Thread count must be at least 1")
        sys.exit(1)

    if args.threads > 500:
        print("[!] Maximum thread count is 500")
        sys.exit(1)

    # parse the ports argument and determine which ports to scan
    if args.ports == "common":
        ports = COMMON_PORTS
        ports_desc = f"common ({len(COMMON_PORTS)} ports)" # description 
    else:
        try:
            # parse the user-specified ports and handle any errors
            ports = parse_ports(args.ports)
        except ValueError as e: # catch any errors raised
            print(f"[!] {e}")
            sys.exit(1)
        # custom port description
        ports_desc = f"{len(ports)} port(s)"
    
    # check if the user has confirmed they have permission to scan the target
    if not args.authorized:
        print("[!] Scan cancelled. Only scan systems you own or have explicit permission to test.")
        sys.exit(1)

    # print the scan information header to the console
    print_scan_info(args.host, ip, ports_desc, args.threads, args.timeout, args.banner)

    open_ports = []
    closed_ports = 0
    
    # use a thread pool to scan ports concurrently for faster execution
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        # objects stored in dictionary to return back to later
        futures = {
            # submit the scan_port function to the thread pool for each port and store the future object in a dictionary
            executor.submit(scan_port, ip, port, args.timeout, args.banner): port
            for port in ports
        }
        # loop through the completed futures as soon as they finish
        for future in as_completed(futures):
            try:
                # unpack the result of the future object into variables
                port, is_open, service, banner = future.result()
            except Exception as e:
                print(f"[!] Worker error: {e}")
                continue
            # check if port is open and format the output accordingly
            if is_open:
                # format the output line for an open port with its service and banner
                line = f"  [+] {port:<6}/tcp  open    {service:<12}"
                if banner:
                    safe_banner = "".join(c for c in banner if c.isprintable() and c not in '\r\n\t').strip()
                    line += f"  | {safe_banner.splitlines()[0][:55]}"

                print(line)
                
                # save result for later output to file or JSON
                open_ports.append((port, service, banner))
            else:
                closed_ports += 1

    # sort the list of open ports by port number for better readability
    open_ports.sort(key=lambda x: x[0])

    print(f"\n  {'─' * 55}") # separator line
    # print the summary of the scan results to the console
    print(f"  [*] {len(open_ports)} open port(s) found on {args.host}")
    print(f"[*] Open Ports   : {len(open_ports)}")
    print(f"[*] Closed Ports : {closed_ports}")
    print(f"[*] Total Ports  : {len(ports)}")
    print(f"  [*] Finished: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    # save the results to a text file or JSON file if specified by the user
    if args.output:
        save_results(open_ports, args.output, args.host, ip)
    if args.json:
        save_json_results(open_ports, args.json, args.host, ip)
    
    # print the total number of open ports found and the total scan time to the console
    print(f"\n[*] {len(open_ports)}/{len(ports)} "
          f"ports open")
    elapsed = (datetime.now() - start_time).total_seconds()
    print(f"Scan Time: {elapsed:.2f}s")

    


if __name__ == "__main__":
    main()
