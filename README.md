# NetSentry

NetSentry is a small defensive network-monitoring project with two features:

1. **Traffic anomaly detection:** upload flow-level CSV data and use Isolation Forest to flag unusual rows.
2. **Software inventory advisories:** upload an authorized software inventory and check package versions against the public OSV vulnerability service.

The inventory check is based on software package metadata, not on a phone number. Optional contact fields are ignored and are never submitted to OSV. This does not scan devices or establish that a device is safe; verify findings with the advisory publisher and your organization's patch process.

## Run locally

Use Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py
```

## Traffic data

Upload authorized flow CSV data directly, or provide an authorized PCAP/PCAPNG capture. Packet captures are converted locally into bidirectional IPv4/IPv6 flow rows using packet lengths, timestamps, endpoints, protocol, and ports; payload contents are not inspected. A capture without ground-truth labels can be analyzed but cannot be evaluated against labels.

For a quick walkthrough, use **Download synthetic sample flow CSV** in the app, then upload that CSV. It contains multiple varying flows and `BENIGN` / `SYNTHETIC_ATTACK` labels; the app selects its `Label` column and preselects `BENIGN` as the benign value. The sample is synthetic and is not real network traffic.

The PCAP converter currently processes up to 250,000 packets per upload and splits flows after 60 seconds of inactivity. It supports Ethernet, Linux cooked, raw IP, PPP, and Radiotap/802.11 link layers, extracting offline IPv4/IPv6 TCP/UDP and other IP traffic. Captures containing only non-IP traffic (such as ARP) cannot produce IP flows. Public flow datasets to start with:

- [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

The app shows the number of input rows, varying numeric features, and labeled rows before analysis. It selects numeric columns and excludes the optional label column from model input. Keep identifiers and labels out of the selected feature set. When a label column is selected, choose all values that mean benign traffic to calculate accuracy, precision, recall, F1, and a confusion matrix. Every other non-empty label is treated as an attack. These metrics describe the uploaded sample, not performance on future traffic; for a meaningful evaluation, validate on separate labeled traffic. Isolation Forest is an unsupervised baseline: flagged rows need administrator review and are not proof of malicious activity.

For large files, prepare a smaller sample before uploading. Uploaded files are processed by the local Streamlit app.

## Software inventory format

Required CSV columns:

```csv
asset_id,ecosystem,package_name,package_version,contact_number
device-001,npm,example-package,1.2.3,+15551234567
```

`asset_id`, `ecosystem`, `package_name`, and `package_version` are required. The contact number is optional and ignored by the application. OSV queries only package ecosystem/name/version. The inventory feature is intended for package/dependency advisories; it does not identify OS-level or handset vulnerabilities from a phone number.

Each package version is checked against the public [OSV API](https://osv.dev/). Temporary request failures are retried, and final lookup failures are reported rather than treated as clean results. Findings include the severity information OSV provides and a link to the OSV advisory. Do not upload inventory you are not authorized to process. The application does not retain uploaded files after the local session ends, but the package coordinates sent to OSV leave your machine.

## Tests

```bash
python -m pytest
```
