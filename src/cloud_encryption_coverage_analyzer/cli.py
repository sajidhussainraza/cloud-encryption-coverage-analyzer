"""CLI for Cloud Encryption Coverage Analyzer."""
import argparse, json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
try:
    from cloud_encryption_coverage_analyzer.core import analyze
except ImportError:  # direct file execution
    from core import analyze

DEMO = json.loads('[{"id": "db-prod", "at_rest": true, "in_transit": true, "customer_managed_key": true, "key_rotation_days": 90, "algorithm": "AES-256", "tls_version": "TLS1.3"}, {"id": "db-legacy", "at_rest": false, "in_transit": false, "customer_managed_key": false, "key_rotation_days": 900, "algorithm": "DES", "tls_version": "TLS1.0"}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="Cloud Encryption Coverage Analyzer - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON file: list of items (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
