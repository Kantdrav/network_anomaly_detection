from io import StringIO

import pandas as pd
import pytest
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether, LLC, SNAP
from scapy.layers.ppp import PPP
from scapy.utils import PcapNgWriter, PcapWriter

import app


def test_synthetic_sample_csv_has_varying_features_and_both_labels():
    sample = pd.read_csv(StringIO(app.SAMPLE_FLOW_CSV))

    assert len(sample) > 1
    assert app.numeric_feature_columns(sample, "Label")
    assert set(sample["Label"]) == {"BENIGN", "SYNTHETIC_ATTACK"}


def test_numeric_feature_columns_excludes_label_and_constant_columns():
    data = pd.DataFrame(
        {
            "bytes": [10, 20, 30],
            "constant": [1, 1, 1],
            "label": [0, 1, 0],
            "text": ["a", "b", "c"],
        }
    )

    assert app.numeric_feature_columns(data, "label") == ["bytes"]


def test_detect_anomalies_adds_predictions_and_scores():
    data = pd.DataFrame({"bytes": [10, 11, 9, 12, 10000], "packets": [1, 1, 2, 1, 100]})

    result = app.detect_anomalies(data, ["bytes", "packets"], contamination=0.2)

    assert len(result) == len(data)
    assert set(result["anomaly"]) <= {"Normal", "Anomaly"}
    assert result["anomaly"].eq("Anomaly").sum() == 1
    assert result["anomaly_score"].notna().all()


def test_detect_anomalies_rejects_features_without_numeric_values():
    data = pd.DataFrame({"feature": ["bad", "data"]})

    with pytest.raises(ValueError, match="no usable numeric values"):
        app.detect_anomalies(data, ["feature"], contamination=0.05)


def test_detect_anomalies_handles_rows_with_only_missing_features():
    data = pd.DataFrame({"bytes": [10, 11, None], "packets": [1, 2, None]})

    result = app.detect_anomalies(data, ["bytes", "packets"], contamination=0.2)

    assert len(result) == len(data)
    assert result["anomaly_score"].notna().all()


@pytest.mark.parametrize("writer_type", [PcapWriter, PcapNgWriter])
def test_pcap_to_flows_extracts_bidirectional_flow_features(writer_type, tmp_path):
    capture_path = tmp_path / "sample.pcap"
    writer = writer_type(str(capture_path))
    writer.write(
        Ether()
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / TCP(sport=12345, dport=443)
    )
    writer.write(
        Ether()
        / IP(src="192.0.2.2", dst="192.0.2.1")
        / TCP(sport=443, dport=12345)
    )
    writer.close()

    flows = app.pcap_to_flows(capture_path.read_bytes())

    assert len(flows) == 1
    assert flows.loc[0, "Total Fwd Packets"] == 1
    assert flows.loc[0, "Total Backward Packets"] == 1
    assert flows.loc[0, "Source IP"] == "192.0.2.1"
    assert flows.loc[0, "Destination IP"] == "192.0.2.2"
    assert "Flow Bytes/s" in flows.columns


def test_pcap_to_flows_rejects_invalid_capture():
    with pytest.raises(ValueError, match="Could not read the packet capture"):
        app.pcap_to_flows(b"not a packet capture")


def test_pcap_dns_query_summary_counts_queries_and_flags_review_clues(tmp_path):
    capture_path = tmp_path / "dns-queries.pcap"
    writer = PcapWriter(str(capture_path))
    ethernet = Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")
    normal_query = (
        ethernet
        / IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.test"))
    )
    writer.write(normal_query)
    writer.write(normal_query)
    writer.write(
        ethernet
        / IP(src="192.0.2.10", dst="192.0.2.53")
        / UDP(sport=53001, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="a1b2c3d4e5f6g7h8j9k0.example.test"),
        )
    )
    writer.close()

    summary = app.pcap_dns_query_summary(capture_path.read_bytes())

    normal = summary.loc[summary["DNS query"] == "example.test"].iloc[0]
    unusual = summary.loc[
        summary["DNS query"] == "a1b2c3d4e5f6g7h8j9k0.example.test"
    ].iloc[0]
    assert normal["Query count"] == 2
    assert normal["Review clue"] == ""
    assert unusual["Review clue"] == "Long, high-entropy label; review"


def test_pcap_dns_query_summary_rejects_invalid_capture():
    with pytest.raises(ValueError, match="Could not read the packet capture"):
        app.pcap_dns_query_summary(b"not a packet capture")


def test_pcap_to_flows_decodes_raw_ip_link_type(tmp_path):
    capture_path = tmp_path / "raw-ip.pcap"
    writer = PcapWriter(str(capture_path), linktype=101)
    writer.write(IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=12345, dport=443))
    writer.write(IP(src="192.0.2.2", dst="192.0.2.1") / TCP(sport=443, dport=12345))
    writer.close()

    flows = app.pcap_to_flows(capture_path.read_bytes())

    assert len(flows) == 1
    assert flows.loc[0, "Total Fwd Packets"] == 1
    assert flows.loc[0, "Total Backward Packets"] == 1


def test_pcap_to_flows_decodes_ppp_link_type(tmp_path):
    capture_path = tmp_path / "ppp.pcap"
    writer = PcapWriter(str(capture_path), linktype=9)
    writer.write(PPP() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=12345, dport=443))
    writer.write(PPP() / IP(src="192.0.2.2", dst="192.0.2.1") / TCP(sport=443, dport=12345))
    writer.close()

    flows = app.pcap_to_flows(capture_path.read_bytes())

    assert len(flows) == 1
    assert flows.loc[0, "Total Fwd Packets"] == 1
    assert flows.loc[0, "Total Backward Packets"] == 1


def test_pcap_to_flows_decodes_radiotap_wifi_link_type(tmp_path):
    capture_path = tmp_path / "wifi.pcap"
    writer = PcapWriter(str(capture_path), linktype=127)
    writer.write(
        RadioTap()
        / Dot11(
            type=2,
            subtype=0,
            addr1="00:00:00:00:00:02",
            addr2="00:00:00:00:00:01",
            addr3="00:00:00:00:00:02",
        )
        / LLC()
        / SNAP(code=0x0800)
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / TCP(sport=12345, dport=443)
    )
    writer.write(
        RadioTap()
        / Dot11(
            type=2,
            subtype=0,
            addr1="00:00:00:00:00:01",
            addr2="00:00:00:00:00:02",
            addr3="00:00:00:00:00:01",
        )
        / LLC()
        / SNAP(code=0x0800)
        / IP(src="192.0.2.2", dst="192.0.2.1")
        / TCP(sport=443, dport=12345)
    )
    writer.close()

    flows = app.pcap_to_flows(capture_path.read_bytes())

    assert len(flows) == 1
    assert flows.loc[0, "Total Fwd Packets"] == 1
    assert flows.loc[0, "Total Backward Packets"] == 1


def test_pcap_to_flows_decodes_radiotap_inside_pcapng(tmp_path):
    capture_path = tmp_path / "wifi.pcapng"
    writer = PcapNgWriter(str(capture_path))
    writer.linktype = 127
    writer.write(
        RadioTap()
        / Dot11(
            type=2,
            subtype=0,
            addr1="00:00:00:00:00:02",
            addr2="00:00:00:00:00:01",
            addr3="00:00:00:00:00:02",
        )
        / LLC()
        / SNAP(code=0x0800)
        / IP(src="192.0.2.1", dst="192.0.2.2")
        / TCP(sport=12345, dport=443)
    )
    writer.close()

    flows = app.pcap_to_flows(capture_path.read_bytes())

    assert len(flows) == 1
    assert flows.loc[0, "Source IP"] == "192.0.2.1"


def test_evaluate_anomalies_computes_attack_metrics_and_confusion_matrix():
    result = pd.DataFrame(
        {
            "label": ["BENIGN", "BENIGN", "DoS", "DoS"],
            "anomaly": ["Normal", "Anomaly", "Anomaly", "Normal"],
        }
    )

    metrics, confusion, evaluated_count = app.evaluate_anomalies(
        result,
        "label",
        ["BENIGN"],
    )

    assert metrics == {
        "accuracy": 0.5,
        "precision": 0.5,
        "recall": 0.5,
        "f1": 0.5,
    }
    assert confusion.to_numpy().tolist() == [[1, 1], [1, 1]]
    assert evaluated_count == 4


def test_evaluate_anomalies_skips_empty_labels_and_requires_benign_selection():
    result = pd.DataFrame(
        {
            "label": ["normal", "", None],
            "anomaly": ["Normal", "Anomaly", "Normal"],
        }
    )

    metrics, _, evaluated_count = app.evaluate_anomalies(result, "label", ["normal"])

    assert metrics["accuracy"] == 1.0
    assert evaluated_count == 1
    with pytest.raises(ValueError, match="Select at least one"):
        app.evaluate_anomalies(result, "label", [])


def test_inventory_lookups_do_not_submit_contact_number(monkeypatch):
    submitted = []

    def fake_query(ecosystem, package_name, package_version, timeout=10.0):
        submitted.append((ecosystem, package_name, package_version))
        return [
            {
                "id": "OSV-TEST",
                "summary": "Example advisory",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/example"}],
            }
        ]

    monkeypatch.setattr(app, "query_osv", fake_query)
    inventory = pd.DataFrame(
        [
            {
                "asset_id": "device-1",
                "ecosystem": "npm",
                "package_name": "example",
                "package_version": "1.0.0",
                "contact_number": "+10000000000",
            }
        ]
    )

    results, errors = app.inventory_vulnerability_results(inventory, max_packages=10)

    assert errors == 0
    assert submitted == [("npm", "example", "1.0.0")]
    assert results.loc[0, "advisory_id"] == "OSV-TEST"
    assert results.loc[0, "severity"] == "CVSS_V3: CVSS:3.1/example"
    assert results.loc[0, "advisory_url"] == "https://osv.dev/vulnerability/OSV-TEST"
    assert "contact_number" not in results.columns


def test_query_osv_retries_transient_request_errors(monkeypatch):
    attempts = 0

    class FakeResponse:
        status_code = 200

        @staticmethod
        def raise_for_status():
            return None

        @staticmethod
        def json():
            return {"vulns": [{"id": "OSV-TEST"}]}

    def fake_post(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise app.requests.Timeout("temporary timeout")
        return FakeResponse()

    monkeypatch.setattr(app.requests, "post", fake_post)
    monkeypatch.setattr(app.time, "sleep", lambda _: None)

    assert app.query_osv("npm", "example", "1.0.0") == [{"id": "OSV-TEST"}]
    assert attempts == 2


def test_inventory_lookup_errors_are_counted_not_reported_as_clean(monkeypatch):
    def fail_query(*args, **kwargs):
        raise app.requests.Timeout("service did not respond")

    monkeypatch.setattr(app, "query_osv", fail_query)
    inventory = pd.DataFrame(
        [
            {
                "asset_id": "device-1",
                "ecosystem": "npm",
                "package_name": "example",
                "package_version": "1.0.0",
            }
        ]
    )

    results, errors = app.inventory_vulnerability_results(inventory, max_packages=10)

    assert errors == 1
    assert results.empty
