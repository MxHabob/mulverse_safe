"""Make the ``ms_pqv`` package importable when pytest is run from the repo root."""

from __future__ import annotations

import sys
from pathlib import Path

CRYPTO_ROOT = Path(__file__).resolve().parent.parent
if str(CRYPTO_ROOT) not in sys.path:
    sys.path.insert(0, str(CRYPTO_ROOT))
