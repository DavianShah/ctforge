# PCAP Real Validation — v0.3.2

- Date: 2026-12-04
- Status: **validated against a genuine capture, cross-checked with Wireshark CLI.**

## Method

No real CTF pcap existed locally. Rather than fabricate one, I produced a real
capture with Wireshark's `text2pcap` (crafted IPv4 TCP + UDP frames), converted
with `editcap -F pcap`, and used `capinfos`/`tcpdump` as independent ground truth.
This exercises the real parser on a real pcap file format.

## Results

| Check | capinfos/tcpdump | CTFORGE | Match |
|---|---|---|---|
| File type | pcap, little-endian v2.4 | `pcap (little-endian)` | ✅ |
| Packet count | 2 | `Capture: 2 packets` | ✅ |
| Encapsulation | Ethernet / raw-IP (101) | link type reported | ✅ |
| Protocol distribution (raw-IP) | tcp + udp | `tcp=1, udp=1` | ✅ |
| pcapng input | — | recognized as `pcapng`, packets not decoded (by design) | documented |

## Bug found and fixed

`summarize_ipv4` assumed Ethernet (fixed offset 14) for every packet, so any
non-Ethernet capture (raw-IP linktype 101, Linux SLL 113) decoded as
`unknown`. Fixed to be linktype-aware; added
`pcap_raw_ipv4_linktype_is_decoded`.

## Limits (honest)

- pcapng: header recognized, packets **not** decoded (classic PCAP only).
- No DNS/HTTP payload extraction, no stream reassembly — this build reports
  packet counts, link type, protocol histogram and a bounded packet sample.
- No real CTF pcap was available; this is format/decoder validation, not
  challenge-solving evidence.
- Oversized capture: bounded by the 8 MiB analysis prefix and `MAX_PCAP_PACKETS`.
- Malformed/truncated packets: typed warning, scan stops, no panic.
