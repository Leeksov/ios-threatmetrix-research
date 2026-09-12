"""Paths and sample identity shared by the offline analysis tools."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
RESULTS = ROOT / 'results'
SAMPLE_SHA256 = 'ba4ca36d31c84eed793845167062c6280ca5e4a1325259c66a1e27c1fe7b88a6'


def load_binary():
    parser = argparse.ArgumentParser(description='Analyze the documented TMXProfiling sample locally.')
    parser.add_argument('binary', type=Path, help='Path to the original ARM64 TMXProfiling executable')
    args = parser.parse_args()
    data = args.binary.read_bytes()
    if hashlib.sha256(data).hexdigest() != SAMPLE_SHA256:
        parser.error('SHA-256 does not match the documented ThreatMetrix 7.3.29 sample')
    RESULTS.mkdir(exist_ok=True)
    return data
