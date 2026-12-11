#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 -m compileall -q tlb_shootdown_range_validator tests
python3 -m unittest discover -s tests
python3 -m tlb_shootdown_range_validator acceptance --strict \
  --output artifacts/tlb-shootdown-range-report.json
