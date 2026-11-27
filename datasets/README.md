# Datasets & Controlled PCAP Fixtures

## Included Controlled PCAP Fixtures
Run `backend\.venv\Scripts\python.exe datasets\generate_sample_pcaps.py` to generate:
- `sample_normal_traffic.pcap`: Benign HTTPS and DNS traffic metadata (should trigger 0 alerts).
- `sample_mixed_attacks.pcap`: Normal traffic mixed with a controlled horizontal Port Scan (`203.0.113.45`), C2 port `4444` jumbo frame, and legacy Telnet probe.

## Downloading Public Benchmark Intrusion Datasets
External datasets are **not bundled** due to licensing and file size. Download them from their official academic sources and place the CSV files in this `datasets/` directory:

1. **CIC-IDS2017** (Canadian Institute for Cybersecurity, University of New Brunswick):
   - Official page: https://www.unb.ca/cic/datasets/ids-2017.html
   - Place `MachineLearningCSV` files (e.g., `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`) inside `datasets/`.

2. **UNSW-NB15** (UNSW Canberra Cyber Range Lab):
   - Official page: https://research.unsw.edu.au/projects/unsw-nb15-dataset
   - Place `UNSW_NB15_training-set.csv` / `UNSW_NB15_testing-set.csv` inside `datasets/`.

3. **NSL-KDD** (UNB / Canadian Institute for Cybersecurity):
   - Official page: https://www.unb.ca/cic/datasets/nsl.html

Once a CSV is in `datasets/`, select it on the **ML Anomaly Engine** page in the UI and click **Train / Evaluate** (our `normalize_external_dataset` mapper automatically normalizes common CIC-IDS2017 / UNSW-NB15 / custom columns into the model feature vector).

