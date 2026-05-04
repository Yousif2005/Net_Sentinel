"""
Tests for AnomalyDetector rules.
Run with:  pytest tests/ -v
"""

import pytest
from net_sentinel.detector import AnomalyDetector, Severity


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def detector():
    return AnomalyDetector()


def tcp_pkt(**kwargs):
    base = {
        "protocol": "TCP",
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.1",
        "src_port": 54321,
        "dst_port": 80,
        "flags": ["SYN"],
        "length": 60,
        "payload_size": 0,
        "ttl": 64,
    }
    base.update(kwargs)
    return base


def udp_pkt(**kwargs):
    base = {
        "protocol": "UDP",
        "src_ip": "8.8.8.8",
        "dst_ip": "192.168.1.5",
        "src_port": 53,
        "dst_port": 1234,
        "length": 80,
        "payload_size": 60,
        "ttl": 64,
    }
    base.update(kwargs)
    return base


def arp_pkt(**kwargs):
    base = {
        "protocol": "ARP",
        "src_ip": "192.168.1.1",
        "dst_ip": "192.168.1.2",
        "src_mac": "aa:bb:cc:dd:ee:ff",
        "dst_mac": "ff:ff:ff:ff:ff:ff",
        "arp_op": "request",
        "length": 42,
    }
    base.update(kwargs)
    return base


# ---------------------------------------------------------------------------
# Rule R001 – Blacklisted port
# ---------------------------------------------------------------------------

class TestBlacklistedPort:
    def test_smb_port_triggers(self, detector):
        alerts = detector.analyse(tcp_pkt(dst_port=445))
        rule_ids = [a.rule_id for a in alerts]
        assert "R001" in rule_ids

    def test_rdp_port_triggers(self, detector):
        alerts = detector.analyse(tcp_pkt(dst_port=3389))
        assert any(a.rule_id == "R001" for a in alerts)

    def test_https_does_not_trigger(self, detector):
        alerts = detector.analyse(tcp_pkt(dst_port=443))
        assert not any(a.rule_id == "R001" for a in alerts)

    def test_alert_severity_is_high(self, detector):
        alerts = detector.analyse(tcp_pkt(dst_port=445))
        r001 = next(a for a in alerts if a.rule_id == "R001")
        assert r001.severity == Severity.HIGH


# ---------------------------------------------------------------------------
# Rule R002 – TCP NULL scan
# ---------------------------------------------------------------------------

class TestNullScan:
    def test_null_scan_detected(self, detector):
        alerts = detector.analyse(tcp_pkt(flags=[]))
        assert any(a.rule_id == "R002" for a in alerts)

    def test_normal_syn_not_flagged(self, detector):
        alerts = detector.analyse(tcp_pkt(flags=["SYN"]))
        assert not any(a.rule_id == "R002" for a in alerts)


# ---------------------------------------------------------------------------
# Rule R003 – XMAS scan
# ---------------------------------------------------------------------------

class TestXmasScan:
    def test_xmas_detected(self, detector):
        alerts = detector.analyse(tcp_pkt(flags=["FIN", "PSH", "URG"]))
        assert any(a.rule_id == "R003" for a in alerts)

    def test_fin_only_not_xmas(self, detector):
        alerts = detector.analyse(tcp_pkt(flags=["FIN"]))
        assert not any(a.rule_id == "R003" for a in alerts)


# ---------------------------------------------------------------------------
# Rule R004 – Port scan
# ---------------------------------------------------------------------------

class TestPortScan:
    def test_port_scan_triggers_after_threshold(self, detector):
        detector.PORT_SCAN_SYN_THRESHOLD = 5   # lower for test speed
        src = "1.2.3.4"
        found = False
        for port in range(1, 30):
            alerts = detector.analyse(tcp_pkt(src_ip=src, dst_port=port, flags=["SYN"]))
            if any(a.rule_id == "R004" for a in alerts):
                found = True
                break
        assert found

    def test_different_sources_not_conflated(self, detector):
        detector.PORT_SCAN_SYN_THRESHOLD = 5
        for port in range(1, 4):
            detector.analyse(tcp_pkt(src_ip="10.0.0.1", dst_port=port, flags=["SYN"]))
        # Different source — should not trigger R004
        alerts = detector.analyse(tcp_pkt(src_ip="10.0.0.2", dst_port=9999, flags=["SYN"]))
        assert not any(a.rule_id == "R004" for a in alerts)


# ---------------------------------------------------------------------------
# Rule R008 – Large payload
# ---------------------------------------------------------------------------

class TestLargePayload:
    def test_large_payload_flagged(self, detector):
        alerts = detector.analyse(tcp_pkt(payload_size=15_000))
        assert any(a.rule_id == "R008" for a in alerts)

    def test_normal_payload_ok(self, detector):
        alerts = detector.analyse(tcp_pkt(payload_size=500))
        assert not any(a.rule_id == "R008" for a in alerts)


# ---------------------------------------------------------------------------
# Rule R010 – ARP spoofing
# ---------------------------------------------------------------------------

class TestArpSpoofing:
    def test_arp_spoof_detected(self, detector):
        # First packet establishes MAC
        detector.analyse(arp_pkt(src_ip="192.168.1.1", src_mac="aa:bb:cc:dd:ee:ff"))
        # Second packet uses different MAC for same IP
        alerts = detector.analyse(arp_pkt(src_ip="192.168.1.1", src_mac="11:22:33:44:55:66"))
        assert any(a.rule_id == "R010" for a in alerts)
        r010 = next(a for a in alerts if a.rule_id == "R010")
        assert r010.severity == Severity.CRITICAL

    def test_consistent_mac_ok(self, detector):
        mac = "aa:bb:cc:dd:ee:ff"
        detector.analyse(arp_pkt(src_ip="192.168.1.1", src_mac=mac))
        alerts = detector.analyse(arp_pkt(src_ip="192.168.1.1", src_mac=mac))
        assert not any(a.rule_id == "R010" for a in alerts)


# ---------------------------------------------------------------------------
# Rule R011 – External → internal sensitive port
# ---------------------------------------------------------------------------

class TestExternalToInternal:
    def test_external_ssh_probe(self, detector):
        alerts = detector.analyse(tcp_pkt(
            src_ip="203.0.113.5",   # external
            dst_ip="192.168.1.10",  # internal
            dst_port=22,
            flags=["SYN"],
        ))
        assert any(a.rule_id == "R011" for a in alerts)

    def test_internal_to_internal_ok(self, detector):
        alerts = detector.analyse(tcp_pkt(
            src_ip="192.168.1.1",
            dst_ip="192.168.1.2",
            dst_port=22,
            flags=["SYN"],
        ))
        assert not any(a.rule_id == "R011" for a in alerts)
