"""Test configuration."""

import pytest


@pytest.fixture
def sample_pcap_path(tmp_path):
    """Generate a minimal valid PCAP file for testing."""
    pcap_path = tmp_path / "test.pcap"
    _write_minimal_pcap(pcap_path)
    return pcap_path


def _write_minimal_pcap(path):
    """Write a minimal PCAP with global header and one empty packet."""
    import struct

    # PCAP global header: magic, version, tz, sigfigs, snaplen, network
    global_header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    # Packet header: ts_sec, ts_usec, incl_len, orig_len
    packet_header = struct.pack("<IIII", 1000, 0, 0, 0)

    with open(path, "wb") as f:
        f.write(global_header)
        f.write(packet_header)
