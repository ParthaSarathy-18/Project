"""Live packet capture utilities using Scapy with CICIDS2017-style flow features.

Windows support requires Npcap to be installed on the host machine.
"""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

import numpy as np
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Packet
from scapy.sendrecv import sniff


class FlowData:
    """Container for flow-level statistics."""

    def __init__(self) -> None:
        """Initialize flow tracking structure."""
        self.fwd_packets: list[dict[str, Any]] = []
        self.bwd_packets: list[dict[str, Any]] = []
        self.start_time: float | None = None
        self.last_time: float | None = None
        self.src_port: int = 0
        self.dst_port: int = 0


class PacketCaptureService:
    """Capture packets in fixed windows and compute CICIDS-style flow features."""

    def __init__(self, interface: str | None = None, bpf_filter: str | None = None) -> None:
        """Initialize capture service with flow tracking.

        Args:
            interface: Optional network interface name to capture from.
            bpf_filter: Optional BPF filter expression used by Scapy.
        """
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.flows: dict[tuple[str, str, int, int, str], FlowData] = {}
        self.last_clear_time = time.time()

    def capture_window(self, window_seconds: int = 10) -> dict[str, Any]:
        """Capture packets for a fixed time window and update flow statistics.

        Args:
            window_seconds: Capture duration in seconds.

        Returns:
            Dictionary containing active flows and flow-based features.
        """
        packets = sniff(
            timeout=window_seconds,
            iface=self.interface,
            filter=self.bpf_filter,
            store=True,
        )
        
        # Process packets into flows
        for packet in packets:
            self._process_packet(packet)
        
        # Extract features from all active flows
        return self._extract_all_flow_features()

    def _process_packet(self, packet: Packet) -> None:
        """Process a single packet and update flow statistics.

        Args:
            packet: Scapy packet to process.
        """
        if not packet.haslayer(IP):
            return

        ip_layer = packet[IP]
        protocol = self._get_protocol(packet)
        
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        src_port = 0
        dst_port = 0
        
        # Extract ports for TCP/UDP
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        # Create bidirectional flow key
        flow_key = self._create_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
        is_forward = (src_ip, dst_ip, src_port, dst_port, protocol) == flow_key
        
        # Initialize flow if needed
        if flow_key not in self.flows:
            self.flows[flow_key] = FlowData()
            self.flows[flow_key].src_port = flow_key[2]
            self.flows[flow_key].dst_port = flow_key[3]

        flow = self.flows[flow_key]
        
        # Extract packet info
        packet_time = float(packet.time) if hasattr(packet, 'time') else time.time()
        packet_len = len(packet)
        
        packet_info = {
            'timestamp': packet_time,
            'length': packet_len,
            'header_length': self._get_header_length(packet),
            'flags': self._extract_tcp_flags(packet) if packet.haslayer(TCP) else {},
        }
        
        # Update flow timing
        if flow.start_time is None:
            flow.start_time = packet_time
        flow.last_time = packet_time
        
        # Add to appropriate direction
        if is_forward:
            flow.fwd_packets.append(packet_info)
        else:
            flow.bwd_packets.append(packet_info)

    @staticmethod
    def _create_flow_key(
        src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str
    ) -> tuple[str, str, int, int, str]:
        """Create normalized bidirectional flow key.

        Args:
            src_ip: Source IP address.
            dst_ip: Destination IP address.
            src_port: Source port.
            dst_port: Destination port.
            protocol: Protocol name.

        Returns:
            Normalized 5-tuple flow key.
        """
        # Normalize to ensure bidirectional matching
        if (src_ip, src_port) < (dst_ip, dst_port):
            return (src_ip, dst_ip, src_port, dst_port, protocol)
        return (dst_ip, src_ip, dst_port, src_port, protocol)

    @staticmethod
    def _get_protocol(packet: Packet) -> str:
        """Extract protocol type from packet."""
        if packet.haslayer(TCP):
            return "TCP"
        if packet.haslayer(UDP):
            return "UDP"
        return "OTHER"

    @staticmethod
    def _get_header_length(packet: Packet) -> int:
        """Calculate total header length."""
        header_len = 0
        if packet.haslayer(IP):
            header_len += packet[IP].ihl * 4
        if packet.haslayer(TCP):
            header_len += packet[TCP].dataofs * 4
        elif packet.haslayer(UDP):
            header_len += 8
        return header_len

    @staticmethod
    def _extract_tcp_flags(packet: Packet) -> dict[str, int]:
        """Extract TCP flag information."""
        if not packet.haslayer(TCP):
            return {}
        
        tcp_layer = packet[TCP]
        return {
            'FIN': int(bool(tcp_layer.flags.F)),
            'SYN': int(bool(tcp_layer.flags.S)),
            'RST': int(bool(tcp_layer.flags.R)),
            'PSH': int(bool(tcp_layer.flags.P)),
            'ACK': int(bool(tcp_layer.flags.A)),
            'URG': int(bool(tcp_layer.flags.U)),
            'ECE': int(bool(tcp_layer.flags.E)),
            'CWR': int(bool(tcp_layer.flags.C)),
        }

    def _extract_all_flow_features(self) -> dict[str, Any]:
        """Extract features from all active flows.

        Returns:
            Dictionary with list of flow features and aggregate statistics.
        """
        flow_features_list = []
        protocol_counts = {}
        total_packets = 0
        
        for flow_key, flow in self.flows.items():
            if len(flow.fwd_packets) + len(flow.bwd_packets) > 0:
                features = extract_flow_features(flow)
                flow_features_list.append(features)
                
                # Track protocol distribution
                protocol = flow_key[4]  # Protocol is the 5th element in the flow key
                protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
                total_packets += len(flow.fwd_packets) + len(flow.bwd_packets)
        
        # Calculate protocol distribution (normalized percentages)
        protocol_distribution = {}
        if total_packets > 0:
            for protocol, count in protocol_counts.items():
                protocol_distribution[protocol] = count / total_packets
        
        return {
            'flows': flow_features_list,
            'flow_count': len(flow_features_list),
            'total_packets': total_packets,
            'protocol_distribution': protocol_distribution,
        }

    def clear_flows(self) -> None:
        """Clear all flow data (called after prediction)."""
        self.flows.clear()
        self.last_clear_time = time.time()


def extract_flow_features(flow: FlowData) -> dict[str, float]:
    """Extract CICIDS2017-style features from a flow.

    This function computes features in the EXACT order expected by the trained model.
    Feature order matches models/network_feature_columns.pkl.

    Args:
        flow: Flow data containing forward and backward packets.

    Returns:
        Dictionary mapping feature names to values in exact model order.
    """
    features = {}
    
    # Basic counts
    total_fwd = len(flow.fwd_packets)
    total_bwd = len(flow.bwd_packets)
    total_packets = total_fwd + total_bwd
    
    # Timing
    duration = 0.0
    if flow.start_time and flow.last_time:
        duration = max(flow.last_time - flow.start_time, 0.000001)  # Avoid division by zero
    
    # Packet lengths
    fwd_lengths = [p['length'] for p in flow.fwd_packets]
    bwd_lengths = [p['length'] for p in flow.bwd_packets]
    all_lengths = fwd_lengths + bwd_lengths
    
    total_fwd_len = sum(fwd_lengths)
    total_bwd_len = sum(bwd_lengths)
    total_len = total_fwd_len + total_bwd_len
    
    # Inter-arrival times
    fwd_iats = []
    if len(flow.fwd_packets) > 1:
        fwd_iats = [flow.fwd_packets[i]['timestamp'] - flow.fwd_packets[i-1]['timestamp'] 
                    for i in range(1, len(flow.fwd_packets))]
    
    bwd_iats = []
    if len(flow.bwd_packets) > 1:
        bwd_iats = [flow.bwd_packets[i]['timestamp'] - flow.bwd_packets[i-1]['timestamp'] 
                    for i in range(1, len(flow.bwd_packets))]
    
    all_packets_sorted = sorted(flow.fwd_packets + flow.bwd_packets, key=lambda x: x['timestamp'])
    flow_iats = []
    if len(all_packets_sorted) > 1:
        flow_iats = [all_packets_sorted[i]['timestamp'] - all_packets_sorted[i-1]['timestamp']
                     for i in range(1, len(all_packets_sorted))]
    
    # TCP Flags
    flag_counts = {'FIN': 0, 'SYN': 0, 'RST': 0, 'PSH': 0, 'ACK': 0, 'URG': 0, 'ECE': 0, 'CWR': 0}
    fwd_psh = 0
    bwd_psh = 0
    fwd_urg = 0
    bwd_urg = 0
    
    for p in flow.fwd_packets:
        for flag, count in p.get('flags', {}).items():
            flag_counts[flag] += count
            if flag == 'PSH':
                fwd_psh += count
            if flag == 'URG':
                fwd_urg += count
    
    for p in flow.bwd_packets:
        for flag, count in p.get('flags', {}).items():
            flag_counts[flag] += count
            if flag == 'PSH':
                bwd_psh += count
            if flag == 'URG':
                bwd_urg += count
    
    # Header lengths
    fwd_header_lens = [p['header_length'] for p in flow.fwd_packets]
    bwd_header_lens = [p['header_length'] for p in flow.bwd_packets]
    
    # Helper functions for safe stats
    def safe_mean(lst): return float(np.mean(lst)) if lst else 0.0
    def safe_std(lst): return float(np.std(lst)) if lst else 0.0
    def safe_min(lst): return float(np.min(lst)) if lst else 0.0
    def safe_max(lst): return float(np.max(lst)) if lst else 0.0
    def safe_sum(lst): return float(np.sum(lst)) if lst else 0.0
    def safe_var(lst): return float(np.var(lst)) if lst else 0.0
    
    # Build features in EXACT order from network_feature_columns.pkl
    features['Destination Port'] = float(flow.dst_port)
    features['Flow Duration'] = duration * 1e6  # Convert to microseconds
    features['Total Fwd Packets'] = float(total_fwd)
    features['Total Backward Packets'] = float(total_bwd)
    features['Total Length of Fwd Packets'] = float(total_fwd_len)
    features['Total Length of Bwd Packets'] = float(total_bwd_len)
    features['Fwd Packet Length Max'] = safe_max(fwd_lengths)
    features['Fwd Packet Length Min'] = safe_min(fwd_lengths) if fwd_lengths else 0.0
    features['Fwd Packet Length Mean'] = safe_mean(fwd_lengths)
    features['Fwd Packet Length Std'] = safe_std(fwd_lengths)
    features['Bwd Packet Length Max'] = safe_max(bwd_lengths)
    features['Bwd Packet Length Min'] = safe_min(bwd_lengths) if bwd_lengths else 0.0
    features['Bwd Packet Length Mean'] = safe_mean(bwd_lengths)
    features['Bwd Packet Length Std'] = safe_std(bwd_lengths)
    features['Flow Bytes/s'] = total_len / duration if duration > 0 else 0.0
    features['Flow Packets/s'] = total_packets / duration if duration > 0 else 0.0
    features['Flow IAT Mean'] = safe_mean(flow_iats)
    features['Flow IAT Std'] = safe_std(flow_iats)
    features['Flow IAT Max'] = safe_max(flow_iats)
    features['Flow IAT Min'] = safe_min(flow_iats) if flow_iats else 0.0
    features['Fwd IAT Total'] = safe_sum(fwd_iats)
    features['Fwd IAT Mean'] = safe_mean(fwd_iats)
    features['Fwd IAT Std'] = safe_std(fwd_iats)
    features['Fwd IAT Max'] = safe_max(fwd_iats)
    features['Fwd IAT Min'] = safe_min(fwd_iats) if fwd_iats else 0.0
    features['Bwd IAT Total'] = safe_sum(bwd_iats)
    features['Bwd IAT Mean'] = safe_mean(bwd_iats)
    features['Bwd IAT Std'] = safe_std(bwd_iats)
    features['Bwd IAT Max'] = safe_max(bwd_iats)
    features['Bwd IAT Min'] = safe_min(bwd_iats) if bwd_iats else 0.0
    features['Fwd PSH Flags'] = float(fwd_psh)
    features['Bwd PSH Flags'] = float(bwd_psh)
    features['Fwd URG Flags'] = float(fwd_urg)
    features['Bwd URG Flags'] = float(bwd_urg)
    features['Fwd Header Length'] = safe_sum(fwd_header_lens)
    features['Bwd Header Length'] = safe_sum(bwd_header_lens)
    features['Fwd Packets/s'] = total_fwd / duration if duration > 0 else 0.0
    features['Bwd Packets/s'] = total_bwd / duration if duration > 0 else 0.0
    features['Min Packet Length'] = safe_min(all_lengths) if all_lengths else 0.0
    features['Max Packet Length'] = safe_max(all_lengths)
    features['Packet Length Mean'] = safe_mean(all_lengths)
    features['Packet Length Std'] = safe_std(all_lengths)
    features['Packet Length Variance'] = safe_var(all_lengths)
    features['FIN Flag Count'] = float(flag_counts['FIN'])
    features['SYN Flag Count'] = float(flag_counts['SYN'])
    features['RST Flag Count'] = float(flag_counts['RST'])
    features['PSH Flag Count'] = float(flag_counts['PSH'])
    features['ACK Flag Count'] = float(flag_counts['ACK'])
    features['URG Flag Count'] = float(flag_counts['URG'])
    features['CWE Flag Count'] = float(flag_counts['CWR'])
    features['ECE Flag Count'] = float(flag_counts['ECE'])
    features['Down/Up Ratio'] = total_bwd / total_fwd if total_fwd > 0 else 0.0
    features['Average Packet Size'] = total_len / total_packets if total_packets > 0 else 0.0
    features['Avg Fwd Segment Size'] = total_fwd_len / total_fwd if total_fwd > 0 else 0.0
    features['Avg Bwd Segment Size'] = total_bwd_len / total_bwd if total_bwd > 0 else 0.0
    features['Fwd Header Length.1'] = safe_sum(fwd_header_lens)  # Duplicate column in CICIDS
    features['Fwd Avg Bytes/Bulk'] = 0.0  # Bulk transfer features (complex to compute)
    features['Fwd Avg Packets/Bulk'] = 0.0
    features['Fwd Avg Bulk Rate'] = 0.0
    features['Bwd Avg Bytes/Bulk'] = 0.0
    features['Bwd Avg Packets/Bulk'] = 0.0
    features['Bwd Avg Bulk Rate'] = 0.0
    features['Subflow Fwd Packets'] = float(total_fwd)
    features['Subflow Fwd Bytes'] = float(total_fwd_len)
    features['Subflow Bwd Packets'] = float(total_bwd)
    features['Subflow Bwd Bytes'] = float(total_bwd_len)
    features['Init_Win_bytes_forward'] = 0.0  # Window size from first SYN packet
    features['Init_Win_bytes_backward'] = 0.0
    features['act_data_pkt_fwd'] = float(total_fwd)
    features['min_seg_size_forward'] = safe_min(fwd_lengths) if fwd_lengths else 0.0
    features['Active Mean'] = 0.0  # Active/Idle time (complex to compute accurately)
    features['Active Std'] = 0.0
    features['Active Max'] = 0.0
    features['Active Min'] = 0.0
    features['Idle Mean'] = 0.0
    features['Idle Std'] = 0.0
    features['Idle Max'] = 0.0
    features['Idle Min'] = 0.0
    
    return features