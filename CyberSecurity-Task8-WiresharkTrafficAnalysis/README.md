# Task 8: Wireshark Traffic Analysis

## Objective

Capture network traffic between the two lab VMs, then use display filters to study HTTP, HTTPS, DNS, ARP and the TCP three-way handshake.

## Lab environment

- Isolated VirtualBox host-only network `192.168.56.0/24`
- Analyst VM `192.168.56.10` (Kali), where the capture runs on the host-only interface. The NAT adapter is disabled during the capture.
- Target VM `192.168.56.20` (Ubuntu Server)
- Both machines are owned by the author.

## Tools used

- Wireshark and tshark
- capinfos
- curl, ping, ssh, dig

## Steps performed

1. Find the interface name. Confirm it from the output (for example `eth1`).
   ```
   ip a
   ```
2. Start the capture, limited to lab traffic, for 150 seconds.
   ```
   sudo tshark -i <interface> -f "host 192.168.56.10 or host 192.168.56.20 or arp" -a duration:150 -w wireshark_capture.pcap
   ```
3. While it runs, generate traffic from another terminal:
   ```
   curl http://192.168.56.20
   curl -k https://192.168.56.20
   ping -c 4 192.168.56.20
   ssh <lab-user>@192.168.56.20
   ```
   Also run one DNS query with `dig`. The DNS method used (dnsmasq on the target or `/etc/hosts`) is stated under Results.
4. Confirm the capture lasted at least 120 seconds.
   ```
   capinfos wireshark_capture.pcap
   ```

## Display filters

| Filter | Shows |
| --- | --- |
| `http` | Plain HTTP requests and responses. |
| `dns` | DNS queries and answers. |
| `arp` | ARP requests and replies that map IP addresses to MAC addresses. |
| `tcp.flags.syn==1 && tcp.flags.ack==0` | The first packet (SYN) of each new TCP connection. |
| `tcp.stream eq 0` | All packets of the first TCP conversation. |

## TCP three-way handshake

A TCP connection starts with three packets: the client sends SYN, the server answers SYN/ACK, and the client sends ACK.

_To be completed with the real output from the lab run._

| Step | Frame | Seq | Ack |
| --- | --- | --- | --- |
| SYN |  |  |  |
| SYN/ACK |  |  |  |
| ACK |  |  |  |

## HTTP vs HTTPS

HTTP sends the request line and headers as readable text, so anyone on the path can read them. HTTPS wraps the same data in encrypted TLS records, and only the handshake and addresses stay visible. The server uses a self-signed certificate, so curl needs `-k` to skip certificate verification.

## Sanitisation

Only dummy lab credentials are used. Before publishing the capture, check that it holds no real secrets:

```
tshark -r wireshark_capture.pcap -Y "http.authorization || http.cookie"
```

## Glossary

- IP: the address that identifies a host on a network.
- MAC: the hardware address of a network interface on the local link.
- Port: a number that identifies a service on a host.
- TCP: a connection-oriented protocol that delivers data in order and retransmits losses.
- UDP: a connectionless protocol that sends datagrams without setup or delivery guarantees.
- SYN/ACK: the TCP reply that accepts a connection request and acknowledges it.
- DNS: the system that turns names into IP addresses.
- ARP: the protocol that finds the MAC address for an IP address on the local network.
- TLS: the protocol that encrypts and authenticates traffic such as HTTPS.
- Packet vs frame: a frame is the link-layer unit (for example Ethernet), and a packet is the network-layer unit (IP) carried inside it.

## Results

_To be completed with the real output from the lab run._

- DNS method used:
- `capinfos` duration:

| Filter | Packet count |
| --- | --- |
| `http` |  |
| `dns` |  |
| `arp` |  |
| `tcp.flags.syn==1 && tcp.flags.ack==0` |  |

## Outcome

_To be completed with the real output from the lab run._

## Evidence files expected

- `wireshark_capture.pcap`
- `screenshots/` (see [screenshots/README.md](screenshots/README.md))

## References

- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html_chunked/)
