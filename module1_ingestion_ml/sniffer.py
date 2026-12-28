from pathlib import Path
from typing import Callable, Iterator, Any

from scapy.all import IP, TCP, UDP, PcapReader, sniff


def parse_packet(packet: Any) -> dict | None:
    """
    Extract structured information from an IPv4 TCP/UDP packet.

    Returns None for unsupported packets.
    """

    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]

    if packet.haslayer(TCP):
        transport = packet[TCP]
        protocol = "TCP"
        src_port = int(transport.sport)
        dst_port = int(transport.dport)
        flags = str(transport.flags)

    elif packet.haslayer(UDP):
        transport = packet[UDP]
        protocol = "UDP"
        src_port = int(transport.sport)
        dst_port = int(transport.dport)
        flags = ""

    else:
        return None

    return {
        "timestamp": float(packet.time),
        "src_ip": str(ip_layer.src),
        "dst_ip": str(ip_layer.dst),
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "flags": flags,
        "byte_count": len(packet),
    }


def replay_pcap(pcap_path: str | Path) -> Iterator[dict]:
    """
    Read a PCAP file and yield one parsed TCP/UDP packet at a time.
    """

    path = Path(pcap_path)

    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    with PcapReader(str(path)) as reader:
        for packet in reader:
            parsed = parse_packet(packet)

            if parsed is not None:
                yield parsed


def sniff_live(
    interface: str,
    callback: Callable[[dict], None],
    bpf_filter: str | None = None,
    timeout: int | None = None,
) -> int:
    """
    Capture live packets and send parsed packets to a callback.

    Requires appropriate packet-capture permissions.
    Returns the number of supported packets processed.
    """

    processed = 0

    def process(packet: Any) -> None:
        nonlocal processed

        parsed = parse_packet(packet)

        if parsed is not None:
            callback(parsed)
            processed += 1

    sniff(
        iface=interface,
        prn=process,
        store=False,
        filter=bpf_filter,
        timeout=timeout,
    )

    return processed