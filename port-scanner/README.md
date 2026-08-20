# 🔍 Python Port Scanner

A simple TCP port scanner written in Python using the built-in `socket` library.

This tool was developed as a practical cybersecurity project to understand TCP connections, socket programming, and basic port scanning concepts.

## 🚀 Features

* Scan an IP address or hostname.
* Resolve hostnames to IPv4 addresses.
* Scan a custom range of TCP ports.
* Identify open TCP ports using `socket.connect_ex()`.
* Display common service names for well-known ports.
* Show scanning progress.
* Display the total scan time.
* Handle invalid input and interrupted scans.

## 🛠️ Technologies

* Python 3
* Socket
* Colorama

## ⚙️ How It Works

The scanner attempts to establish a TCP connection to each port in the specified range.

If the connection succeeds, the port is considered open.

The scanning process is:

1. Enter an IP address or hostname.
2. Resolve the target hostname to an IP address.
3. Enter the starting port.
4. Enter the ending port.
5. Create a TCP socket for each port.
6. Attempt to connect to the target.
7. Record successfully connected ports.
8. Display the results.

## 📦 Installation

Clone the repository:

```bash
git clone https://github.com/YOUR_USERNAME/Penetration-testing-tools.git
cd Penetration-testing-tools/port-scanner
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

The program will ask for:

* Target IP address or hostname
* Starting port
* Ending port

### Example

```text
Enter IP or Hostname:
127.0.0.1

From beginning of port:
1

To End of port:
1000
```

## 📊 Example Result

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

* Python socket programming
* TCP/IP fundamentals
* TCP connections
* Port scanning concepts
* Hostname resolution
* Input validation
* Exception handling
* Basic penetration testing concepts

## ⚠️ Legal & Ethical Use

Use this tool only against systems and networks that you own or have explicit permission to test.

Unauthorized scanning may violate organizational policies or applicable laws.

## 🔮 Future Improvements

Planned improvements may include:

* Multithreaded scanning
* Command-line arguments
* Configurable timeout
* Service/banner detection
* JSON and CSV result export
* Improved reporting
* Additional scanning techniques

## 📌 Status

Educational project — currently a basic TCP connect port scanner.
