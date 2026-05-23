# Getting Started with PacketWatch

## Prerequisites

- Python 3.10 or higher
- pip (Python package manager)
- A PCAP file to analyze (a sample is bundled with the project)

## Installation

### From Source

```bash
# Clone the repository
git clone https://github.com/Yash-Patil-1/PacketWatch.git
cd PacketWatch

# Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install PacketWatch
pip install -e .

# Verify installation
packetwatch --version
```

### With Dev Dependencies

To install testing and development tools:

```bash
pip install -e ".[dev]"
```

## Quick Demo

Run PacketWatch on the bundled sample PCAP:

```bash
packetwatch analyze sample_traffic.pcap --verbose
```

This will:
1. Read the PCAP file (184 packets with 6 attack scenarios)
2. Reconstruct 120+ bidirectional flows
3. Run all 5 detection modules
4. Detect 9+ anomalies across all attack types
5. Display a colorized terminal report

### Generate Full Reports

```bash
packetwatch analyze sample_traffic.pcap --output ./reports --format all
```

This generates three files in `./reports/`:
- `pw_analysis_sample_traffic.html` — Interactive HTML report with charts
- `pw_analysis_sample_traffic.json` — Structured JSON for SIEM ingestion
- `pw_analysis_sample_traffic.txt` — Colorized terminal text report

## What's Next?

- [Usage Guide](usage.md) — Detailed CLI examples
- [Detection Rules](rules.md) — All 5 detection modules explained
- [Architecture](architecture.md) — Technical architecture overview
- [Development](development.md) — Contributing and extending
