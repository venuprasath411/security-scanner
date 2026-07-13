import socket
import requests
import sys
from urllib.parse import urlparse

# 1. Network Scan: Check for open ports
def scan_ports(target_ip, ports=[21, 22, 80, 443, 8080]):
    print(f"\n[*] Scanning common ports on {target_ip}...")
    open_ports = []
    for port in ports:
        # Create a TCP socket
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5) # Time to wait for response
        result = s.connect_ex((target_ip, port)) # Returns 0 if port is open
        if result == 0:
            print(f"  [+] Port {port} is OPEN")
            open_ports.append(port)
        s.close()
    return open_ports

# 2. Web Scan: Analyze HTTP Security Headers
def check_security_headers(url):
    print(f"\n[*] Checking HTTP security headers for {url}...")
    headers_to_check = [
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Strict-Transport-Security"
    ]
    
    missing_headers = []
    try:
        response = requests.get(url, timeout=5)
        for header in headers_to_check:
            if header in response.headers:
                print(f"  [✓] {header}: Present")
            else:
                print(f"  [✗] {header}: MISSING")
                missing_headers.append(header)
    except requests.exceptions.RequestException as e:
        print(f"  [!] Error connecting to URL: {e}")
    
    return missing_headers

# 3. Web Scan: Look for exposed configuration files
def check_misconfigurations(url):
    print(f"\n[*] Checking for common misconfigurations...")
    sensitive_paths = ["/.git/", "/config.php", "/robots.txt", "/wp-admin/"]
    exposed_paths = []
    
    for path in sensitive_paths:
        test_url = url.rstrip('/') + path
        try:
            res = requests.get(test_url, timeout=3)
            if res.status_code == 200:
                print(f"  [!] Potential Leak: {test_url} returned Status 200")
                exposed_paths.append(test_url)
        except requests.exceptions.RequestException:
            pass
    return exposed_paths

# Main Execution Flow
def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <url_or_ip>")
        print("Example: python scanner.py https://example.com")
        sys.exit(1)
        
    target = sys.argv[1]
    
    # Clean URL and extract IP
    if not target.startswith(('http://', 'https://')):
        target_url = "http://" + target
    else:
        target_url = target
        
    parsed_url = urlparse(target_url)
    hostname = parsed_url.netloc
    
    try:
        target_ip = socket.gethostbyname(hostname)
        print(f"Target Resolved: {hostname} -> {target_ip}")
    except socket.gaierror:
        print("[!] Could not resolve hostname. Exiting.")
        sys.exit(1)

    # Run the module functions
    open_ports = scan_ports(target_ip)
    missing_headers = check_security_headers(target_url)
    exposed_files = check_misconfigurations(target_url)
    
    # Generate the Markdown Report
    report_name = f"scan_report_{hostname}.md"
    with open(report_name, "w") as f:
        f.write(f"# Security Scan Report for {hostname}\n\n")
        f.write(f"- **Target IP:** {target_ip}\n")
        f.write(f"- **Target URL:** {target_url}\n\n")
        
        f.write("## 1. Open Ports Found\n")
        if open_ports:
            for p in open_ports: f.write(f"- Port {p}\n")
        else:
            f.write("- No common ports open.\n")
            
        f.write("\n## 2. Missing Security Headers\n")
        if missing_headers:
            for h in missing_headers: f.write(f"- {h}\n")
        else:
            f.write("- All checked security headers are intact!\n")
            
        f.write("\n## 3. Exposed Paths/Misconfigurations\n")
        if exposed_files:
            for path in exposed_files: f.write(f"- Found: {path}\n")
        else:
            f.write("- No obvious configuration files exposed.\n")
            
    print(f"\n[✓] Scan complete! Report saved as: {report_name}")

if __name__ == "__main__":
    main()
