# Screenshots checklist

Take one screenshot per item.

- [ ] `ip a` showing the capture interface
- [ ] The `tshark` capture command running
- [ ] `capinfos wireshark_capture.pcap` showing the duration
- [ ] Filter `http`
- [ ] Filter `dns`
- [ ] Filter `arp`
- [ ] Filter `tcp.flags.syn==1 && tcp.flags.ack==0`
- [ ] Filter `tcp.stream eq 0` showing the three-way handshake
- [ ] The sanitisation check with `tshark -Y "http.authorization || http.cookie"`

Before saving, crop out personal usernames, the Windows host name and email addresses.
