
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
        _, src_ip, dst_ip, protocol = key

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

def stream_window_features(
    packets: Iterable[dict],
    window_seconds: float = 2.0,
) -> Iterable[dict]:
    """
    Incrementally aggregate chronologically ordered packets.

    Retains only statistics for the current event-time window.
    """

    if window_seconds <= 0:
        raise ValueError(
            "window_seconds must be greater than zero"
        )

    groups = {}
    current_window = None

    def build_features(group_key, stats):
        window_id, src_ip, dst_ip, protocol = group_key
        last_packet = stats["last_packet"]

        total_packets = stats["pkt_count"]

        syn_ratio = (
            stats["syn_count"] / total_packets
            if protocol == "TCP"
            else 0.0
        )

        return {
            "timestamp": float(
                last_packet["timestamp"]
            ),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(
                last_packet["src_port"]
            ),
            "dst_port": int(
                last_packet["dst_port"]
            ),
            "protocol": protocol,
            "flags": ",".join(
                sorted(stats["flags"])
            ),
            "pkt_count": total_packets,
            "byte_count": stats["byte_count"],
            "syn_ratio": syn_ratio,
            "unique_dst_ports": len(
                stats["destination_ports"]
            ),
        }

    def flush_groups():
        for group_key in sorted(groups):
            yield build_features(
                group_key,
                groups[group_key],
            )

    for packet in packets:
        timestamp = float(packet["timestamp"])

        if timestamp < 0:
            raise ValueError(
                "Packet timestamp cannot be negative"
            )

        window_id = int(timestamp // window_seconds)

        if (
            current_window is not None
            and window_id < current_window
        ):
            raise ValueError(
                "Packets cannot move to an earlier event-time window"
            )

        if current_window is None:
            current_window = window_id

        elif window_id != current_window:
            yield from flush_groups()

            groups.clear()
            current_window = window_id

        protocol = packet["protocol"].upper()

        group_key = (
            window_id,
            packet["src_ip"],
            packet["dst_ip"],
            protocol,
        )

        if group_key not in groups:
            groups[group_key] = {
                "pkt_count": 0,
                "byte_count": 0,
                "syn_count": 0,
                "destination_ports": set(),
                "flags": set(),
                "last_packet": None,
            }

        stats = groups[group_key]

        stats["pkt_count"] += 1
        stats["byte_count"] += int(
            packet["byte_count"]
        )

        stats["destination_ports"].add(
            int(packet["dst_port"])
        )

        flags = packet["flags"]

        if flags:
            stats["flags"].add(flags)

        if (
            protocol == "TCP"
            and "S" in flags
            and "A" not in flags
        ):
            stats["syn_count"] += 1

        stats["last_packet"] = packet

    yield from flush_groups()
