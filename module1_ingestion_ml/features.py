
from collections import defaultdict
from typing import Iterable


def extract_window_features(
    packets: Iterable[dict],
    window_seconds: float = 2.0,
) -> list[dict]:
    """
    Aggregate packet records into fixed event-time windows.

    Groups traffic by source IP, destination IP and protocol.
    Destination ports are deliberately not part of the grouping key,
    allowing port scans to be detected.
    """

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")

    windows = defaultdict(list)

    for packet in packets:
        timestamp = float(packet["timestamp"])

        if timestamp < 0:
            raise ValueError("Packet timestamp cannot be negative")

        window_id = int(timestamp // window_seconds)

        key = (
            window_id,
            packet["src_ip"],
            packet["dst_ip"],
            packet["protocol"].upper(),
        )

        windows[key].append(packet)

    results = []

    for key, group in sorted(windows.items()):
        window_id, src_ip, dst_ip, protocol = key

        total_packets = len(group)
        total_bytes = sum(
            int(packet["byte_count"]) for packet in group
        )

        destination_ports = {
            int(packet["dst_port"]) for packet in group
        }

        tcp_syn_count = sum(
            1
            for packet in group
            if packet["protocol"].upper() == "TCP"
            and "S" in packet["flags"]
            and "A" not in packet["flags"]
        )

        syn_ratio = (
            tcp_syn_count / total_packets
            if protocol == "TCP"
            else 0.0
        )

        last_packet = group[-1]

        results.append({
            "timestamp": float(last_packet["timestamp"]),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(last_packet["src_port"]),
            "dst_port": int(last_packet["dst_port"]),
            "protocol": protocol,
            "flags": ",".join(
                sorted({
                    packet["flags"]
                    for packet in group
                    if packet["flags"]
                })
            ),
            "pkt_count": total_packets,
            "byte_count": total_bytes,
            "syn_ratio": syn_ratio,
            "unique_dst_ports": len(destination_ports),
        })

    return results
