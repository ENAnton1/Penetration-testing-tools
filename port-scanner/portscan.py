#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
🔍 Port Scanner - A simple tool to scan for open ports
A project for learning basic Penetration Testing
"""

import socket
import sys
import time
from colorama import Fore, Back, Style, init

# Activate colors on all operating systems
init(autoreset=True)

def print_header():
    """Print a beautiful program header"""
    print("\n" + "="*60)
    print(Fore.CYAN + Back.BLACK + "🔍 PORT SCANNER - NETWORK SCANNING TOOL 🔍" + Style.RESET_ALL)
    print("="*60 + "\n")

def get_user_input():
    """Receive inputs from the user"""
    print(Fore.YELLOW + "📝 Enter Scan Configuration:\n" + Style.RESET_ALL)
    
    # Receive IP or Hostname
    target = input(Fore.GREEN + "Enter IP or Hostname (e.g., google.com or 127.0.0.1): " + Style.RESET_ALL).strip()
    
    # Try to resolve hostname to IP address
    try:
        ip_address = socket.gethostbyname(target)
        print(Fore.CYAN + f"✅ Target resolved successfully: {target} → {ip_address}\n" + Style.RESET_ALL)
    except socket.gaierror:
        print(Fore.RED + f"❌ Error: Could not resolve hostname '{target}'\n" + Style.RESET_ALL)
        sys.exit(1)
    
    # Receive ports range
    try:
        start_port = int(input(Fore.GREEN + "From beginning of port (1-65535): " + Style.RESET_ALL))
        end_port = int(input(Fore.GREEN + "To End of port (1-65535): " + Style.RESET_ALL))
        
        # Validate the port range
        if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
            raise ValueError("The port range is invalid!")
            
    except ValueError as e:
        print(Fore.RED + f"❌ Error in inputs: {e}\n" + Style.RESET_ALL)
        sys.exit(1)
    
    return ip_address, start_port, end_port

def scan_port(ip, port, timeout=1):
    """
    Scan a single port
    
    Parameters:
        ip: IP address
        port: Port number
        timeout: Allowed time (in seconds)
    
    Returns:
        True if the port is open
        False if the port is closed
    """
    try:
        # Create a socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        
        # Try to connect
        result = sock.connect_ex((ip, port))
        sock.close()
        
        # If result is 0 = Connection succeeded = Port is open
        return result == 0
        
    except socket.timeout:
        return False
    except socket.error:
        return False
    except Exception as e:
        print(Fore.RED + f"⚠️ Unexpected error on port {port}: {e}" + Style.RESET_ALL)
        return False

def scan_ports(ip, start_port, end_port, timeout=1):
    """
    Scan a range of ports
    
    Parameters:
        ip: IP address
        start_port: Beginning port
        end_port: Ending port
        timeout: Allowed time for each port
    
    Returns:
        List of open ports
    """
    open_ports = []
    total_ports = end_port - start_port + 1
    scanned = 0
    
    print(Fore.CYAN + f"\n🔄 Scanning ports from {start_port} to {end_port}...\n" + Style.RESET_ALL)
    print(Fore.YELLOW + "Press Ctrl+C to stop the scan\n" + Style.RESET_ALL)
    
    try:
        for port in range(start_port, end_port + 1):
            # Display scanning progress
            scanned += 1
            percentage = (scanned / total_ports) * 100
            print(Fore.MAGENTA + f"[{percentage:5.1f}%] Scanning port {port}...", end='\r' + Style.RESET_ALL)
            
            # Scan the port
            if scan_port(ip, port, timeout):
                open_ports.append(port)
                print(Fore.GREEN + f"[✓] Port {port} is open! " + " "*20 + Style.RESET_ALL)
    
    except KeyboardInterrupt:
        print(Fore.YELLOW + f"\n\n⚠️ Scan stopped by user (Scanned {scanned}/{total_ports} ports)\n" + Style.RESET_ALL)
    
    return open_ports

def get_service_name(port):
    """
    Try to get the service name associated with the port
    
    Examples:
        80 → HTTP
        443 → HTTPS
        22 → SSH
    """
    common_ports = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt",
        27017: "MongoDB",
        6379: "Redis",
    }
    return common_ports.get(port, "Unknown")

def display_results(ip, open_ports, scan_time):
    """
    Display scan results in an organized and clear format
    
    Parameters:
        ip: Scanned IP address
        open_ports: List of open ports
        scan_time: Time taken for the scan
    """
    print("\n" + "="*60)
    print(Fore.CYAN + "📊 SCAN RESULTS:" + Style.RESET_ALL)
    print("="*60)
    
    print(Fore.YELLOW + f"\n🎯 Target: {ip}")
    print(f"⏱️  Time Elapsed: {scan_time:.2f} seconds")
    print(f"🔓 Number of Open Ports: {len(open_ports)}\n" + Style.RESET_ALL)
    
    if open_ports:
        print(Fore.GREEN + "Open Ports List:" + Style.RESET_ALL)
        print("-" * 60)
        print(f"{'Port':<15} {'Service':<25} {'Status':<15}")
        print("-" * 60)
        
        for port in sorted(open_ports):
            service = get_service_name(port)
            print(Fore.GREEN + f"{port:<15} {service:<25} {'✓ Open':<15}" + Style.RESET_ALL)
        
        print("-" * 60)
    else:
        print(Fore.RED + "❌ No open ports were found!" + Style.RESET_ALL)
    
    print("\n" + "="*60 + "\n")

def main():
    """Main application function"""
    print_header()
    
    try:
        # Receive user inputs
        ip, start_port, end_port = get_user_input()
        
        # Measure starting time
        start_time = time.time()
        
        # Scan ports
        open_ports = scan_ports(ip, start_port, end_port, timeout=1)
        
        # Calculate time elapsed
        end_time = time.time()
        scan_time = end_time - start_time
        
        # Display the final results
        display_results(ip, open_ports, scan_time)
        
        # Security tips
        print(Fore.CYAN + "💡 Security Tips:" + Style.RESET_ALL)
        print("• Only use this tool on devices/networks you have permission to scan.")
        print("• Certain ports might require root/administrator privileges for accurate scanning.")
        print("• For faster scanning performance, consider using threading (Advanced Version).\n")
        
    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n\n👋 Program terminated by user." + Style.RESET_ALL)
    except Exception as e:
        print(Fore.RED + f"\n❌ An error occurred: {e}\n" + Style.RESET_ALL)

if __name__ == "__main__":
    main()