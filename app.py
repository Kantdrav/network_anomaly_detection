from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from io import BytesIO
from math import log2
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import requests
import streamlit as st
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.ppp import PPP
from scapy.packet import Raw
from scapy.utils import PcapReader
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler


OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_MAX_RETRIES = 2
OSV_RETRY_BACKOFF_SECONDS = 0.5
INVENTORY_COLUMNS = {
    "asset_id",
    "ecosystem",
    "package_name",
    "package_version",
}
MAX_PCAP_PACKETS = 250_000
FLOW_IDLE_TIMEOUT_SECONDS = 60
RAW_IP_LINK_TYPES = {12, 101, 228, 229}
DNS_TRIAGE_COLUMNS = ["Source IP", "DNS query", "Query count", "Review clue"]
SAMPLE_FLOW_CSV = """Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Flow Bytes/s,Flow Packets/s,Label
420000,5,4,840,620,3476.19,21.43,BENIGN
810000,7,5,1010,720,2135.80,14.81,BENIGN
1250000,9,7,1380,960,1872.00,12.80,BENIGN
560000,4,6,640,890,2732.14,17.86,BENIGN
2100000,11,8,1720,1120,1352.38,9.05,BENIGN
980000,6,4,910,610,1551.02,10.20,BENIGN
3300000,15,12,2400,1850,1287.88,8.18,BENIGN
670000,5,3,770,430,1791.04,11.94,BENIGN
1750000,10,9,1640,1390,1731.43,10.86,BENIGN
1120000,8,6,1260,980,2000.00,12.50,BENIGN
2650000,13,10,2080,1570,1377.36,8.68,BENIGN
740000,6,7,960,1010,2662.16,17.57,BENIGN
1420000,9,5,1440,770,1556.34,9.86,BENIGN
890000,7,6,1120,940,2314.61,14.61,BENIGN
2500,120,0,84500,0,33800000.00,48000.00,SYNTHETIC_ATTACK
12000,200,2,160000,120,13343333.33,16833.33,SYNTHETIC_ATTACK
"""


@dataclass
class FlowStats:
    first_seen: float
    last_seen: float
    protocol: int
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    forward_sizes: list[int] = field(default_factory=list)
    backward_sizes: list[int] = field(default_factory=list)


def pcap_to_flows(capture: bytes) -> pd.DataFrame:
    """Convert an offline PCAP/PCAPNG byte stream into bidirectional IP flows."""
    flows: dict[tuple[int, tuple[str, int], tuple[str, int]], FlowStats] = {}
    completed: list[FlowStats] = []
    packet_count = 0

    try:
        with PcapReader(BytesIO(capture)) as reader:
            linktype = getattr(reader, "linktype", None)
            for packet in reader:
                packet_count += 1
                if packet_count > MAX_PCAP_PACKETS:
                    raise ValueError(
                        f"Capture exceeds the {MAX_PCAP_PACKETS:,}-packet processing limit. "
                        "Trim the capture or use a smaller sample."
                    )

                decoded_packet = packet
                if IP not in decoded_packet and IPv6 not in decoded_packet:
                    packet_bytes = bytes(packet)
                    if linktype == 127 or (
                        isinstance(packet, Raw) and packet_bytes[:2] == b"\x00\x00"
                    ):
                        decoded_packet = RadioTap(packet_bytes)
                    elif linktype == 105 and isinstance(packet, Raw):
                        decoded_packet = Dot11(packet_bytes)
                    elif linktype == 9 and isinstance(packet, Raw):
                        decoded_packet = PPP(packet_bytes)
                    elif (
                        linktype in RAW_IP_LINK_TYPES or isinstance(packet, Raw)
                    ) and packet_bytes:
                        ip_version = packet_bytes[0] >> 4
                        if ip_version == 4:
                            decoded_packet = IP(packet_bytes)
                        elif ip_version == 6:
                            decoded_packet = IPv6(packet_bytes)

                if IP in decoded_packet:
                    network = decoded_packet[IP]
                    source_ip, destination_ip = network.src, network.dst
                    protocol = int(network.proto)
                elif IPv6 in decoded_packet:
                    network = decoded_packet[IPv6]
                    source_ip, destination_ip = network.src, network.dst
                    protocol = int(network.nh)
                else:
                    continue

                if TCP in decoded_packet:
                    source_port, destination_port = (
                        int(decoded_packet[TCP].sport),
                        int(decoded_packet[TCP].dport),
                    )
                elif UDP in decoded_packet:
                    source_port, destination_port = (
                        int(decoded_packet[UDP].sport),
                        int(decoded_packet[UDP].dport),
                    )
                else:
                    source_port, destination_port = 0, 0

                timestamp = float(packet.time)
                if not np.isfinite(timestamp):
                    continue
                packet_size = len(network)
                source_endpoint = (source_ip, source_port)
                destination_endpoint = (destination_ip, destination_port)
                endpoint_a, endpoint_b = sorted((source_endpoint, destination_endpoint))
                key = (protocol, endpoint_a, endpoint_b)

                flow = flows.get(key)
                if flow is not None and timestamp - flow.last_seen > FLOW_IDLE_TIMEOUT_SECONDS:
                    completed.append(flow)
                    del flows[key]
                    flow = None

                if flow is None:
                    flow = FlowStats(
                        first_seen=timestamp,
                        last_seen=timestamp,
                        protocol=protocol,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                        source_port=source_port,
                        destination_port=destination_port,
                    )
                    flows[key] = flow

                flow.last_seen = max(flow.last_seen, timestamp)
                direction_sizes = (
                    flow.forward_sizes
                    if source_endpoint == (flow.source_ip, flow.source_port)
                    else flow.backward_sizes
                )
                direction_sizes.append(packet_size)
    except ValueError:
        raise
    except (OSError, EOFError, Scapy_Exception) as error:
        raise ValueError(f"Could not read the packet capture: {error}") from error

    completed.extend(flows.values())
    if not completed:
        raise ValueError(
            "No IPv4 or IPv6 packets were found in this capture "
            f"(link type {linktype}). It may contain only non-IP traffic or use "
            "an unsupported link layer."
        )

    rows: list[dict[str, int | float | str]] = []
    for flow in completed:
        forward = np.asarray(flow.forward_sizes, dtype=float)
        backward = np.asarray(flow.backward_sizes, dtype=float)
        duration_seconds = max(flow.last_seen - flow.first_seen, 0.0)
        total_packets = len(forward) + len(backward)
        total_bytes = float(forward.sum() + backward.sum())
        row: dict[str, int | float | str] = {
            "Source IP": flow.source_ip,
            "Destination IP": flow.destination_ip,
            "Source Port": flow.source_port,
            "Destination Port": flow.destination_port,
            "Protocol": flow.protocol,
            "Flow Duration": duration_seconds * 1_000_000,
            "Total Fwd Packets": len(forward),
            "Total Backward Packets": len(backward),
            "Total Length of Fwd Packets": int(forward.sum()),
            "Total Length of Bwd Packets": int(backward.sum()),
            "Flow Bytes/s": total_bytes / duration_seconds if duration_seconds else 0.0,
            "Flow Packets/s": total_packets / duration_seconds if duration_seconds else 0.0,
        }
        for prefix, sizes in (("Fwd", forward), ("Bwd", backward)):
            row[f"{prefix} Packet Length Max"] = float(sizes.max()) if sizes.size else 0.0
            row[f"{prefix} Packet Length Min"] = float(sizes.min()) if sizes.size else 0.0
            row[f"{prefix} Packet Length Mean"] = float(sizes.mean()) if sizes.size else 0.0
            row[f"{prefix} Packet Length Std"] = float(sizes.std()) if sizes.size else 0.0
        rows.append(row)

    return pd.DataFrame(rows)


def dns_review_clue(query_name: str) -> str:
    """Flag long, high-entropy DNS labels as clues for manual review."""
    for label in query_name.split("."):
        if len(label) < 20:
            continue
        frequencies = Counter(label).values()
        entropy = -sum(
            (count / len(label)) * log2(count / len(label))
            for count in frequencies
        )
        if entropy >= 3.5:
            return "Long, high-entropy label; review"
    return ""


def pcap_dns_query_summary(capture: bytes) -> pd.DataFrame:
    """Summarize DNS query names and source IPs without sending capture data externally."""
    query_counts: Counter[tuple[str, str]] = Counter()
    packet_count = 0

    try:
        with PcapReader(BytesIO(capture)) as reader:
            linktype = getattr(reader, "linktype", None)
            for packet in reader:
                packet_count += 1
                if packet_count > MAX_PCAP_PACKETS:
                    raise ValueError(
                        f"Capture exceeds the {MAX_PCAP_PACKETS:,}-packet processing limit. "
                        "Trim the capture or use a smaller sample."
                    )

                decoded_packet = packet
                if IP not in decoded_packet and IPv6 not in decoded_packet:
                    packet_bytes = bytes(packet)
                    if linktype == 127 or (
                        isinstance(packet, Raw) and packet_bytes[:2] == b"\x00\x00"
                    ):
                        decoded_packet = RadioTap(packet_bytes)
                    elif linktype == 105 and isinstance(packet, Raw):
                        decoded_packet = Dot11(packet_bytes)
                    elif linktype == 9 and isinstance(packet, Raw):
                        decoded_packet = PPP(packet_bytes)
                    elif (
                        linktype in RAW_IP_LINK_TYPES or isinstance(packet, Raw)
                    ) and packet_bytes:
                        ip_version = packet_bytes[0] >> 4
                        if ip_version == 4:
                            decoded_packet = IP(packet_bytes)
                        elif ip_version == 6:
                            decoded_packet = IPv6(packet_bytes)

                if DNS not in decoded_packet or int(decoded_packet[DNS].qr) != 0:
                    continue
                if IP in decoded_packet:
                    source_ip = str(decoded_packet[IP].src)
                elif IPv6 in decoded_packet:
                    source_ip = str(decoded_packet[IPv6].src)
                else:
                    continue

                questions = decoded_packet[DNS].qd
                if questions is None:
                    continue
                if not isinstance(questions, (list, tuple)):
                    questions = [questions]
                for question in questions:
                    if not isinstance(question, DNSQR) or not question.qname:
                        continue
                    query_name = (
                        question.qname.decode("utf-8", errors="replace")
                        if isinstance(question.qname, bytes)
                        else str(question.qname)
                    )
                    query_name = query_name.rstrip(".").strip().lower()
                    if query_name:
                        query_counts[(source_ip, query_name)] += 1
    except ValueError:
        raise
    except (OSError, EOFError, Scapy_Exception) as error:
        raise ValueError(f"Could not read the packet capture: {error}") from error

    rows = [
        {
            "Source IP": source_ip,
            "DNS query": query_name,
            "Query count": count,
            "Review clue": dns_review_clue(query_name),
        }
        for (source_ip, query_name), count in query_counts.items()
    ]
    return pd.DataFrame(rows, columns=DNS_TRIAGE_COLUMNS).sort_values(
        ["Query count", "DNS query"],
        ascending=[False, True],
        ignore_index=True,
    )


def numeric_feature_columns(data: pd.DataFrame, label_column: str | None = None) -> list[str]:
    """Return numeric columns with at least one usable value, excluding labels."""
    excluded = {label_column} if label_column else set()
    columns: list[str] = []
    for column in data.columns:
        if column in excluded:
            continue
        values = pd.to_numeric(data[column], errors="coerce").replace(
            [np.inf, -np.inf], np.nan
        )
        if values.notna().any() and values.nunique(dropna=True) > 1:
            columns.append(column)
    return columns


def detect_anomalies(
    data: pd.DataFrame,
    feature_columns: list[str],
    contamination: float,
) -> pd.DataFrame:
    """Fit an Isolation Forest and append its prediction and score to the rows."""
    if not feature_columns:
        raise ValueError("Select at least one varying numeric feature.")
    if not 0.0 < contamination <= 0.5:
        raise ValueError("Contamination must be greater than 0 and at most 0.5.")

    features = data[feature_columns].apply(pd.to_numeric, errors="coerce")
    features = features.replace([np.inf, -np.inf], np.nan)
    usable_columns = features.columns[features.notna().any()].tolist()
    if not usable_columns:
        raise ValueError("The selected features contain no usable numeric values.")

    features = features[usable_columns].fillna(features[usable_columns].median())
    pipeline = make_pipeline(
        SimpleImputer(strategy="median"),
        StandardScaler(),
        IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100,
            n_jobs=-1,
        ),
    )
    predictions = pipeline.fit_predict(features)
    scores = pipeline[-1].score_samples(pipeline[:-1].transform(features))

    result = data.copy()
    result["anomaly"] = np.where(predictions == -1, "Anomaly", "Normal")
    result["anomaly_score"] = scores
    return result


def evaluate_anomalies(
    result: pd.DataFrame,
    label_column: str,
    benign_labels: list[str],
) -> tuple[dict[str, float], pd.DataFrame, int]:
    """Compare anomaly predictions with dataset labels, treating non-benign as attacks."""
    if label_column not in result.columns:
        raise ValueError(f"Label column {label_column!r} was not found.")
    if "anomaly" not in result.columns:
        raise ValueError("Run anomaly detection before evaluating labels.")
    if not benign_labels:
        raise ValueError("Select at least one label value that means benign traffic.")

    labels = result[label_column].astype("string").str.strip()
    valid_rows = labels.notna() & labels.ne("")
    if not valid_rows.any():
        raise ValueError("The selected label column has no non-empty labels.")

    truth = (~labels.loc[valid_rows].isin(benign_labels)).astype(int)
    prediction = result.loc[valid_rows, "anomaly"].map({"Normal": 0, "Anomaly": 1})
    if prediction.isna().any():
        raise ValueError("Anomaly predictions must contain only 'Normal' or 'Anomaly'.")

    metrics = {
        "accuracy": float(accuracy_score(truth, prediction)),
        "precision": float(precision_score(truth, prediction, zero_division=0)),
        "recall": float(recall_score(truth, prediction, zero_division=0)),
        "f1": float(f1_score(truth, prediction, zero_division=0)),
    }
    matrix = confusion_matrix(truth, prediction, labels=[0, 1])
    confusion = pd.DataFrame(
        matrix,
        index=pd.Index(["Benign", "Attack"], name="Actual"),
        columns=pd.Index(["Predicted benign", "Predicted attack"], name="Prediction"),
    )
    return metrics, confusion, int(valid_rows.sum())


def query_osv(
    ecosystem: str,
    package_name: str,
    package_version: str,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Look up advisories for one exact package version using the public OSV API."""
    for attempt in range(OSV_MAX_RETRIES + 1):
        try:
            response = requests.post(
                OSV_QUERY_URL,
                json={
                    "package": {"ecosystem": ecosystem, "name": package_name},
                    "version": package_version,
                },
                timeout=timeout,
            )
        except requests.RequestException:
            if attempt == OSV_MAX_RETRIES:
                raise
            time.sleep(OSV_RETRY_BACKOFF_SECONDS * (2**attempt))
            continue

        if response.status_code in {429, 500, 502, 503, 504} and attempt < OSV_MAX_RETRIES:
            time.sleep(OSV_RETRY_BACKOFF_SECONDS * (2**attempt))
            continue
        response.raise_for_status()
        break

    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("OSV returned an unexpected response.")
    vulnerabilities = payload.get("vulns", [])
    if not isinstance(vulnerabilities, list):
        raise ValueError("OSV returned an unexpected vulnerability response.")
    return vulnerabilities


def osv_severity(advisory: dict[str, Any]) -> str:
    """Return the first severity value OSV provides, without interpreting its score."""
    severity_entries = advisory.get("severity", [])
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            score = str(entry.get("score") or "").strip()
            if score:
                severity_type = str(entry.get("type") or "").strip()
                return f"{severity_type}: {score}" if severity_type else score

    database_specific = advisory.get("database_specific")
    if isinstance(database_specific, dict) and database_specific.get("severity"):
        return str(database_specific["severity"])
    return "Not provided"


def inventory_vulnerability_results(
    inventory: pd.DataFrame,
    max_packages: int,
) -> tuple[pd.DataFrame, int]:
    """Query unique inventory package versions; contact fields are never submitted."""
    missing_columns = INVENTORY_COLUMNS - set(inventory.columns)
    if missing_columns:
        raise ValueError(f"Inventory is missing required columns: {', '.join(sorted(missing_columns))}")
    if max_packages < 1:
        raise ValueError("The package lookup limit must be at least 1.")

    package_rows = inventory.copy()
    for column in ("asset_id", "ecosystem", "package_name", "package_version"):
        package_rows[column] = package_rows[column].fillna("").astype(str).str.strip()
    package_rows = package_rows[
        (package_rows["asset_id"] != "")
        & (package_rows["ecosystem"] != "")
        & (package_rows["package_name"] != "")
        & (package_rows["package_version"] != "")
    ]
    package_rows = package_rows.drop_duplicates(
        subset=["asset_id", "ecosystem", "package_name", "package_version"]
    )

    package_keys = package_rows[["ecosystem", "package_name", "package_version"]].drop_duplicates()
    package_keys = package_keys.head(max_packages)
    queried: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    errors = 0
    for row in package_keys.itertuples(index=False):
        key = (row.ecosystem, row.package_name, row.package_version)
        try:
            queried[key] = query_osv(*key)
        except (requests.RequestException, ValueError):
            errors += 1
            queried[key] = []

    results: list[dict[str, str]] = []
    for row in package_rows.itertuples(index=False):
        key = (row.ecosystem, row.package_name, row.package_version)
        if key not in queried:
            continue
        for advisory in queried[key]:
            advisory_id = str(advisory.get("id") or "").strip() or "Unknown"
            results.append(
                {
                    "asset_id": row.asset_id,
                    "ecosystem": row.ecosystem,
                    "package": row.package_name,
                    "installed_version": row.package_version,
                    "advisory_id": advisory_id,
                    "summary": str(advisory.get("summary") or advisory.get("details") or "No summary provided"),
                    "severity": osv_severity(advisory),
                    "advisory_url": (
                        f"https://osv.dev/vulnerability/{advisory_id}"
                        if advisory_id != "Unknown"
                        else ""
                    ),
                }
            )
    return pd.DataFrame(
        results,
        columns=[
            "asset_id",
            "ecosystem",
            "package",
            "installed_version",
            "advisory_id",
            "summary",
            "severity",
            "advisory_url",
        ],
    ), errors


def render_traffic_monitor() -> None:
    st.subheader("Traffic anomaly detection")
    st.write(
        "Upload a flow-level CSV or an authorized PCAP/PCAPNG capture. Captures are "
        "converted into bidirectional IPv4/IPv6 flow features; packet payload contents "
        "are not inspected."
    )
    st.download_button(
        "Download synthetic sample flow CSV",
        data=SAMPLE_FLOW_CSV.encode("utf-8"),
        file_name="netsentry_sample_flows.csv",
        mime="text/csv",
        help="Contains synthetic BENIGN and SYNTHETIC_ATTACK rows for trying the analysis.",
    )
    st.caption("Sample data is synthetic and does not represent real network activity.")
    upload = st.file_uploader(
        "Upload traffic CSV or packet capture",
        type=["csv", "pcap", "pcapng"],
        key="traffic_upload",
    )
    if upload is None:
        return

    if Path(upload.name).suffix.lower() == ".csv":
        try:
            data = pd.read_csv(upload, low_memory=False)
        except (UnicodeDecodeError, pd.errors.ParserError, ValueError) as error:
            st.error(f"Could not read the CSV: {error}")
            return
    else:
        with st.spinner("Converting packet capture to flows..."):
            try:
                data = pcap_to_flows(upload.getvalue())
            except ValueError as error:
                st.error(str(error))
                return
        st.info(
            f"Converted {len(data):,} flows from {upload.name}. "
            "Generated captures have no ground-truth labels."
        )

    if data.empty:
        st.error("The uploaded file contains no traffic rows.")
        return

    label_options = ["No label column"] + data.columns.tolist()
    suggested_label = next(
        (name for name in ("Label", "label", "Class", "class", "target") if name in data.columns),
        "No label column",
    )
    label_choice = st.selectbox(
        "Label column (optional)",
        label_options,
        index=label_options.index(suggested_label),
    )
    label_column = None if label_choice == "No label column" else label_choice
    candidates = numeric_feature_columns(data, label_column)
    labeled_rows = 0
    if label_column:
        labels = data[label_column].astype("string").str.strip()
        labeled_rows = int((labels.notna() & labels.ne("")).sum())

    summary_columns = st.columns(3)
    summary_columns[0].metric("Rows / flows", f"{len(data):,}")
    summary_columns[1].metric("Varying numeric features", f"{len(candidates):,}")
    summary_columns[2].metric(
        "Rows with labels",
        f"{labeled_rows:,}" if label_column else "Not selected",
    )

    if not candidates:
        st.error(
            f"Found {len(data):,} row(s), but no numeric feature varies across rows. "
            "Anomaly detection needs multiple rows with different numeric values."
        )
        if Path(upload.name).suffix.lower() != ".csv":
            st.info(
                "This capture produced too few distinct flows. Capture a longer period "
                "with more authorized network activity, or try a labeled dataset CSV."
            )
        st.dataframe(data.head(10), use_container_width=True, hide_index=True)
        return

    defaults = candidates[: min(12, len(candidates))]
    selected_features = st.multiselect(
        "Numeric features to use",
        options=candidates,
        default=defaults,
    )
    contamination = st.slider(
        "Expected anomalous fraction",
        min_value=0.01,
        max_value=0.30,
        value=0.05,
        step=0.01,
        help="Isolation Forest uses this to set the anomaly decision threshold.",
    )
    benign_labels: list[str] = []
    if label_column:
        label_values = sorted(
            {
                str(value).strip()
                for value in data[label_column].dropna().unique()
                if str(value).strip()
            }
        )
        st.caption(
            "Labels are excluded from model features. Choose every value that represents "
            "benign traffic; all other non-empty label values count as attacks."
        )
        benign_defaults = [
            value for value in label_values if value.casefold() in {"benign", "normal"}
        ]
        benign_labels = st.multiselect(
            "Benign label value(s)",
            options=label_values,
            default=benign_defaults,
            key="benign_labels",
        )

    if not st.button("Analyze traffic", type="primary"):
        st.caption(f"Loaded {len(data):,} rows and {len(candidates)} usable numeric features.")
        return

    try:
        result = detect_anomalies(data, selected_features, contamination)
    except (ValueError, KeyError) as error:
        st.error(str(error))
        return

    anomaly_count = int((result["anomaly"] == "Anomaly").sum())
    metric_columns = st.columns(3)
    metric_columns[0].metric("Flows analyzed", f"{len(result):,}")
    metric_columns[1].metric("Flagged anomalies", f"{anomaly_count:,}")
    metric_columns[2].metric("Flagged share", f"{anomaly_count / len(result):.1%}")

    st.bar_chart(result["anomaly"].value_counts())
    st.dataframe(
        result.sort_values("anomaly_score").head(100),
        use_container_width=True,
        hide_index=True,
    )
    st.download_button(
        "Download analyzed flows",
        data=result.to_csv(index=False).encode("utf-8"),
        file_name="traffic_anomalies.csv",
        mime="text/csv",
    )

    if label_column:
        if benign_labels:
            try:
                metrics, confusion, evaluated_count = evaluate_anomalies(
                    result,
                    label_column,
                    benign_labels,
                )
            except ValueError as error:
                st.error(str(error))
                return

            st.subheader("Evaluation against dataset labels")
            st.caption(
                f"Evaluated {evaluated_count:,} rows with non-empty labels. "
                "Attack is the positive class. These metrics describe this uploaded sample; "
                "validate on separate labeled traffic before relying on results."
            )
            score_columns = st.columns(4)
            for column, (name, value) in zip(score_columns, metrics.items()):
                column.metric(name.title(), f"{value:.3f}")
            st.dataframe(confusion, use_container_width=True)


def render_vulnerability_inventory() -> None:
    st.subheader("Software inventory advisories")
    st.write(
        "Upload an authorized device/software inventory. Package ecosystem, name, and "
        "version are checked against OSV; contact numbers are ignored and never sent."
    )
    st.caption(
        "This checks known package advisories, not whether a phone number, mobile device, "
        "or operating system is vulnerable."
    )
    upload = st.file_uploader("Upload inventory CSV", type="csv", key="inventory_csv")
    if upload is None:
        st.markdown(
            "Required columns: `asset_id`, `ecosystem`, `package_name`, "
            "`package_version`. Optional columns such as `contact_number` are not used."
        )
        return

    try:
        inventory = pd.read_csv(upload, dtype=str, keep_default_na=False)
    except (UnicodeDecodeError, pd.errors.ParserError, ValueError) as error:
        st.error(f"Could not read the inventory CSV: {error}")
        return

    max_packages = st.number_input(
        "Maximum unique package versions to check",
        min_value=1,
        max_value=500,
        value=50,
        step=1,
    )
    if not st.button("Check package advisories", type="primary"):
        st.caption(f"Loaded {len(inventory):,} inventory rows.")
        return

    try:
        with st.spinner(
            "Checking package versions with OSV. Temporary network failures are retried."
        ):
            findings, errors = inventory_vulnerability_results(inventory, int(max_packages))
    except ValueError as error:
        st.error(str(error))
        return

    if errors:
        st.warning(
            f"{errors} package lookup(s) failed. Check your connection and try again; "
            "failed lookups are not treated as clean results."
        )
    if findings.empty:
        if errors:
            st.error("No advisory results are available because package lookups failed.")
        else:
            st.success("No advisories were returned for the package versions checked.")
        return

    st.warning(f"Found {len(findings):,} package advisory match(es). Review the source advisory before acting.")
    st.dataframe(
        findings,
        column_config={
            "advisory_url": st.column_config.LinkColumn(
                "OSV source",
                display_text="Open advisory",
            )
        },
        use_container_width=True,
        hide_index=True,
    )
    st.download_button(
        "Download advisory results",
        data=findings.to_csv(index=False).encode("utf-8"),
        file_name="package_advisories.csv",
        mime="text/csv",
    )


def render_device_safety_guide() -> None:
    st.subheader("Device botnet safety guide")
    st.write(
        "A phone number cannot determine whether a device is infected. This separate "
        "guide gives you safe, official checks to run directly on your device."
    )
    st.warning(
        "NetSentry does not scan your device or collect your phone number. These steps "
        "can help you investigate, but they cannot prove that a device is clean."
    )

    device_type = st.radio(
        "Choose your device",
        ["Android", "iPhone or iPad"],
        horizontal=True,
    )
    if device_type == "Android":
        st.markdown(
            "1. Open **Google Play Store → profile icon → Play Protect → Scan**.\n"
            "2. In Play Protect settings, make sure app scanning is enabled and follow "
            "any warnings it gives you.\n"
            "3. Install available Android security updates from your device settings."
        )
        st.link_button(
            "Google's official Play Protect guide",
            "https://support.google.com/android/answer/2812853?hl=en",
        )
    else:
        st.markdown(
            "1. Open **Settings → General → Software Update** and install available "
            "iOS/iPadOS updates.\n"
            "2. Review **Settings → General → VPN & Device Management** for profiles "
            "you do not recognize. Work or school devices may be managed; ask the "
            "administrator before removing a profile."
        )
        link_columns = st.columns(2)
        link_columns[0].link_button(
            "Apple's update guide",
            "https://support.apple.com/guide/iphone/update-ios-iph3e504502/ios",
        )
        link_columns[1].link_button(
            "Apple's profile review guide",
            "https://support.apple.com/guide/personal-safety/review-and-delete-configuration-profiles-ips327569a75/web",
        )

    st.subheader("If you still suspect a problem")
    st.markdown(
        "- Remove apps you do not recognize, unless the device is managed by work or school.\n"
        "- Contact your mobile carrier or the device maker through its official website "
        "or support app if you received a botnet or malware warning.\n"
        "- If you suspect an account was accessed, change its password from a trusted "
        "device and enable multi-factor authentication."
    )
    st.caption(
        "Battery drain, data use, or slow performance alone do not prove malware. "
        "Avoid websites that promise to diagnose an infection from your phone number."
    )


def render_pcap_triage() -> None:
    st.subheader("Local PCAP triage")
    st.write(
        "Review DNS queries and flow destinations from an authorized PCAP/PCAPNG "
        "capture. This analysis runs locally and does not query external threat feeds."
    )
    st.warning(
        "DNS names can reveal browsing activity. The capture is inspected on this app "
        "only; nothing is sent to another service."
    )
    upload = st.file_uploader(
        "Upload PCAP or PCAPNG for local triage",
        type=["pcap", "pcapng"],
        key="pcap_triage_upload",
    )
    if upload is None:
        st.caption(
            "The capture limit is 250,000 packets. Encrypted DNS may hide query names."
        )
        return

    if not st.button("Inspect capture locally", type="primary", key="run_pcap_triage"):
        st.caption(f"Loaded {upload.name}. Nothing is sent to external services.")
        return

    try:
        capture = upload.getvalue()
        with st.spinner("Reading flow and DNS metadata locally..."):
            flows = pcap_to_flows(capture)
            dns_summary = pcap_dns_query_summary(capture)
    except ValueError as error:
        st.error(str(error))
        return

    flow_rows = flows.assign(
        Packets=flows["Total Fwd Packets"] + flows["Total Backward Packets"]
    )
    endpoint_summary = (
        flow_rows.groupby(
            ["Source IP", "Destination IP", "Destination Port", "Protocol"],
            as_index=False,
        )
        .agg(
            Flow_segments=("Flow Duration", "size"),
            Packets=("Packets", "sum"),
        )
        .sort_values(["Flow_segments", "Packets"], ascending=[False, False])
    )

    metric_columns = st.columns(3)
    metric_columns[0].metric("Flow segments", f"{len(flows):,}")
    metric_columns[1].metric("Source IPs", f"{flows['Source IP'].nunique():,}")
    metric_columns[2].metric(
        "DNS queries",
        f"{int(dns_summary['Query count'].sum()):,}",
    )

    st.subheader("Observed flow destinations")
    st.caption(
        "Destination counts summarize flows split after 60 seconds of inactivity. "
        "Use your router's device list to map a private source IP to a device."
    )
    st.dataframe(
        endpoint_summary.head(100),
        use_container_width=True,
        hide_index=True,
    )

    st.subheader("DNS query observations")
    if dns_summary.empty:
        st.info(
            "No DNS query names were visible. The capture may not include DNS traffic "
            "or may use encrypted DNS; this is not evidence that the device is clean."
        )
        return

    clue_count = int(dns_summary["Review clue"].ne("").sum())
    if clue_count:
        st.warning(
            f"{clue_count:,} source/name pair(s) have long, high-entropy DNS labels. "
            "This is a review clue only; legitimate services can have similar names."
        )
    else:
        st.info(
            "No long, high-entropy DNS labels matched this simple heuristic. "
            "That does not rule out botnet activity."
        )
    st.caption(
        "Long, high-entropy labels can occur with domain-generation or tunneling "
        "techniques, but this local heuristic is not a malware verdict."
    )
    st.dataframe(
        dns_summary.head(200),
        use_container_width=True,
        hide_index=True,
    )
    st.download_button(
        "Download DNS observations",
        data=dns_summary.to_csv(index=False).encode("utf-8"),
        file_name="pcap_dns_observations.csv",
        mime="text/csv",
    )


def main() -> None:
    st.set_page_config(page_title="NetSentry", page_icon="📡", layout="wide")
    st.title("NetSentry")
    st.caption(
        "Network flow analysis, software advisories, device safety guidance, "
        "and local PCAP triage"
    )
    traffic_tab, inventory_tab, safety_tab, pcap_tab = st.tabs(
        [
            "Traffic monitor",
            "Software inventory",
            "Device safety guide",
            "PCAP triage",
        ]
    )
    with traffic_tab:
        render_traffic_monitor()
    with inventory_tab:
        render_vulnerability_inventory()
    with safety_tab:
        render_device_safety_guide()
    with pcap_tab:
        render_pcap_triage()


if __name__ == "__main__":
    main()
