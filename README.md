# Packet Lens

A command-line packet sniffer that reads pcap captures or listens on a raw socket, decodes Ethernet, IPv4, TCP and UDP headers byte by byte, and logs every packet with a summary of the traffic.

**Built for:** Workora Cyber Security, Task 7 (Network Packet Sniffer)

![The tool running in a terminal](screenshot.png)

![Automated checks](screenshot-checks.png)

## What it does

- Reads pcap capture files from tcpdump or Wireshark, and listens live on Windows and Linux through a raw socket, with administrator rights
- Decodes the Ethernet header with VLAN tags, every IPv4 field with options and fragments, and TCP and UDP ports, flags and payloads
- Checks each IPv4 header with the RFC 1071 checksum, and marks fragments and packets the capture cut short
- Says what each packet carries: DNS names and answers, TLS server names, HTTP request lines, NTP times
- Shows payload bytes in hex and as text, and filters by protocol, port or address
- Sums up a capture: protocols, top ports and senders, TCP flags, odd packets and port scans, all saved to a log file

## Run it

1. Install Python 3.10 or newer.
2. Nothing to install: Python 3.10 or newer is enough.
3. Read the practice capture: `python sniff.py data/office.pcap`, or only its summary: `python sniff.py data/office.pcap --summary`.
4. Look inside the web traffic: `python sniff.py data/office.pcap --port 80 --payload 64`.
5. Filter packets by host: `python sniff.py data/office.pcap --host 192.168.1.66`.
6. Make the sample log: `python sniff.py data/office.pcap --payload 32 --log office-log.txt`.
7. Listen live for 20 seconds, as administrator on Windows or with sudo on Linux: `python sniff.py --live --seconds 20 --log live-log.txt`.
8. Run the checks: `python check.py`.

## How I checked it

- `python check.py` runs the checks that came with the task.
- I manually tested the office and raw-IP captures, packet filtering by host and port, payload inspection and log generation.
- I also tested invalid file handling, incorrect command options and live capture permission handling. All tests behaved as expected.

## Captures and privacy

office-log.txt is the log of the practice capture, which is made up: its internet addresses come from the ranges kept for documentation. I listen live only on my own computer and network. Live captures and their logs can hold private data, so the .gitignore keeps them out of this repository.

Sample network log: [office-log.txt](office-log.txt).

## What this project taught me

This project helped me understand how network packets work and how Ethernet, IPv4, TCP and UDP headers are decoded using Python. Understanding packet structures, checksums and handling incomplete packets was challenging but interesting. Next, I would like to improve my knowledge of live network traffic analysis and cybersecurity.

## What I found

- Top talker: `203.0.113.10` (`shop.example`).
- A TCP SYN port scan from `192.168.1.66` to `192.168.1.10` across 25 ports.
- The HTTP request payload included a plain-text order for `masala dosa` (`item=masala+dosa&table=7`).
