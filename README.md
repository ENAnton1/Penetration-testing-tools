# 🔍 Python Port Scanner

A simple TCP port scanner written in Python using the built-in `socket` library.

This project was developed as a practical cybersecurity and penetration testing learning project to understand how TCP connections can be used to identify potentially open ports on a target host.

## 🚀 Features

- Scan an IP address or hostname.
- Resolve hostnames to IPv4 addresses.
- Scan a custom range of TCP ports.
- Identify reachable/open TCP ports using `socket.connect_ex()`.
- Display common service names for well-known ports.
- Show scanning progress and elapsed time.
- Handle invalid input and interrupted scans.
- Colored terminal output using Colorama.

## ⚙️ How It Works

The scanner creates a TCP socket for each port in the selected range and attempts to establish a connection with the target.

If the TCP connection succeeds, the port is considered open.

The basic process is:

1. Receive an IP address or hostname.
2. Resolve the hostname to an IP address.
3. Receive the starting and ending port numbers.
4. Create a TCP socket.
5. Attempt a connection to each port.
6. Record ports where the connection succeeds.
7. Display the discovered open ports and common service names.

## 🛠️ Technologies

- Python 3
- `socket`
- `sys`
- `time`
- `colorama`

## 📦 Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/python-port-scanner.git
cd python-port-scanner
```

Install the required dependency:

```bash
pip install -r requirements.txt
```

## ▶️ Usage

Run the scanner:

```bash
python port_scanner.py
```

You will be asked to provide:

- Target IP address or hostname
- Starting port
- Ending port

### Example

```text
Enter IP or Hostname:
127.0.0.1

From beginning of port:
1

To End of port:
1000
```

Example output:

```text
[✓] Port 22 is open!
[✓] Port 80 is open!
[✓] Port 443 is open!

SCAN RESULTS:

Target: 127.0.0.1
Number of Open Ports: 3

Port            Service                   Status
------------------------------------------------------------
22              SSH                       ✓ Open
80              HTTP                      ✓ Open
443             HTTPS                     ✓ Open
```

## 🎯 Learning Objectives

This project was created to practice:

- Python network programming
- TCP/IP fundamentals
- Socket programming
- Port scanning concepts
- Basic reconnaissance techniques
- Exception handling
- Input validation
- Command-line application development

## ⚠️ Legal & Ethical Use

This tool is intended for educational purposes and authorized security testing only.

Only scan systems, hosts, and networks that you own or have explicit permission to test.

Unauthorized port scanning may violate organizational policies or applicable laws.

## 🔮 Future Improvements

Possible improvements for future versions:

- Multithreaded scanning for better performance
- Service/banner detection
- TCP and UDP scanning modes
- Command-line arguments using `argparse`
- Configurable socket timeout
- Export scan results to JSON or CSV
- Better reporting and logging
- Improved error handling
- Optional stealth-oriented scanning techniques for controlled lab environments

## 📚 Project Status

Educational project — actively open for improvements and experimentation.
