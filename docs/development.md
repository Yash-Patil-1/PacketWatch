# Development Guide

## Setting Up the Development Environment

```bash
# Clone the repository
git clone https://github.com/Yash-Patil-1/PacketWatch.git
cd PacketWatch

# Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install in development mode with dev dependencies
pip install -e ".[dev]"

# Verify installation
python3 -m pytest tests/ -v
```

## Project Structure

```
src/packetwatch/
├── __init__.py          # Package metadata
├── models.py            # Packet, Flow, Anomaly, AnalysisResult
├── reader.py            # PcapReader with 3 backends
├── analyzer.py          # Analyzer orchestrator + FlowBuilder
├── reporter.py          # Reporter (HTML, JSON, Terminal)
├── main.py              # CLI entry point
│
└── detectors/
    ├── __init__.py      # BaseDetector ABC + registry
    ├── port_scan.py     # Port scan detection
    ├── dns_tunnel.py    # DNS tunnel detection
    ├── beacon.py        # C2 beacon detection
    ├── brute_force.py   # Brute force detection
    └── exfil.py         # Data exfiltration detection
```

## Running Tests

```bash
# Run all tests
python3 -m pytest tests/

# Run with verbose output
python3 -m pytest tests/ -v

# Run with coverage report
python3 -m pytest tests/ --cov=src --cov-report=term-missing

# Run specific test file
python3 -m pytest tests/test_detectors.py -v

# Run specific test
python3 -m pytest tests/test_detectors.py::TestPortScanDetector::test_syn_scan_detected -v
```

**Current test results: 104/104 passing**

Coverage breakdown by module (run `pytest --cov=src --cov-report=term` to get current values):
- `__init__.py` — 100%
- `models.py` — 93%
- `analyzer.py` — 90%
- `detectors/*.py` — 85–99%
- `main.py` — 98%
- `reporter.py` — 95%
- `reader.py` — 54% (raw binary path exercised in unit tests)
- **Total: 83%**

## Building the Package

```bash
# Install build tools
pip install build

# Build wheel and source distribution
python3 -m build

# Check the built distribution
ls dist/
# packetwatch-1.0.0.tar.gz
# packetwatch-1.0.0-py3-none-any.whl
```

## Adding a New Detection Module

Detectors use a **registry pattern** — place a new module in `src/packetwatch/detectors/` and it's automatically discovered.

### 1. Create the Detector File

Create `src/packetwatch/detectors/my_detector.py`:

```python
"""
My Custom Detector

Detects [attack type] via [methodology].

MITRE ATT&CK: TXXXX - Technique Name
"""

from collections import defaultdict

from ..models import Packet, Flow, Anomaly, AnomalySeverity
from . import BaseDetector, register


@register
class MyDetector(BaseDetector):
    """Detects suspicious activity using custom logic."""

    name = "my_detector"
    description = "Detects [attack type] via [methodology]"
    mitre_technique = "TXXXX - Technique Name"
    severity = "MEDIUM"

    # Thresholds (tune these for sensitivity)
    THRESHOLD_COUNT = 5
    TIME_WINDOW = 60.0

    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        anomalies: list[Anomaly] = []

        # Implement your detection logic here
        suspicious_ips = self._analyze_pattern(flows, packets)

        for src_ip, info in suspicious_ips.items():
            anomalies.append(Anomaly(
                detector=self.name,
                severity=AnomalySeverity.MEDIUM,
                title="Suspicious Pattern Detected",
                description=f"{src_ip} exhibited suspicious behavior: {info['detail']}",
                source_ip=src_ip,
                score=min(100, info['count'] * 20),
                details={"count": info["count"], "detail": info["detail"]},
                mitre_technique=self.mitre_technique,
            ))

        return anomalies

    def _analyze_pattern(self, flows: list[Flow], packets: list[Packet]) -> dict:
        # Implement your analysis logic here
        return {}
```

### 2. (Optional) Update Models

If your detector requires new packet or flow fields, update the relevant dataclass in `src/packetwatch/models.py`.

### 3. Run Auto-Discovery Test

```python
# In a Python shell:
from packetwatch.detectors import list_detectors
print(list_detectors())
# Should include "my_detector"
```

### 4. Add Tests

Add test cases in `tests/test_detectors.py`:

```python
class TestMyDetector:
    def setup_method(self):
        self.detector = MyDetector()

    def test_suspicious_pattern_detected(self):
        flows = [
            # Create test flows that should trigger
        ]
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) >= 1
        assert anomalies[0].detector == "my_detector"

    def test_normal_traffic_not_flagged(self):
        flows = [
            # Create benign test flows
        ]
        anomalies = self.detector.detect(flows, [])
        assert len(anomalies) == 0
```

### 5. Run All Tests

```bash
python3 -m pytest tests/ -v
```

## Enhancing the PCAP Reader

The `PcapReader` supports three backends. To add a new backend:

1. Add a detection method like `_check_my_parser()` in `__init__`
2. Add a parsing method `_parse_with_my_parser(filepath)`
3. Add the backend to the `read()` method's priority list

## Customizing Report Templates

HTML reports use Jinja2 templates. Edit `src/packetwatch/templates/report.html` to customize:

- Color scheme (CSS variables in `:root`)
- Layout and sections
- Chart types and styling
- Branding and metadata

## Generating Test Data

A sample PCAP generator is included:

```bash
# Generate a new sample PCAP with attack scenarios
python scripts/generate_sample_pcap.py [output_path]

# Default: sample_traffic.pcap in the project root
```

The generator creates deterministic traffic (seed=42) with:
- SYN port scan (10.0.0.5 → 192.168.1.1, 16 ports)
- FIN scan (10.0.0.99 → 192.168.1.1, 7 ports)
- DNS tunneling (high-entropy domains + high volume)
- C2 beaconing (60s intervals to 203.0.113.5)
- SSH brute force (20 attempts to 10.0.0.1)
- Data exfiltration (~2MB outbound to 203.0.113.200)

## Code Style

- Follow PEP 8 conventions
- Use type hints for all function signatures
- Write docstrings for all public methods
- Keep functions focused and single-purpose
- Use dataclasses for data containers
- Handle exceptions gracefully — don't let one detector's failure crash the pipeline

## Testing Guidelines

- Aim for 90%+ code coverage
- Test edge cases: empty input, missing fields, extreme values (overflow), malformed data
- Use deterministic test data (fixed seeds, explicit values)
- Test both positive (anomaly detected) and negative (no false positive) cases
- Test the full pipeline end-to-end as well as individual components
- Name tests descriptively: `test_[feature]_[condition]_[expected]`
- Use `pytest.approx` for floating-point comparisons in timing tests

## Release Process

1. Update version in `src/packetwatch/__init__.py`
2. Update `pyproject.toml` version if needed
3. Run full test suite: `python3 -m pytest tests/ -v`
4. Build package: `python3 -m build`
5. Verify the wheel installs cleanly
6. Tag the release in git
