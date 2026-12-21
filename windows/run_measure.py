"""Isolated-mode (-I) trusted entrypoint for 13-point compliance measure."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from guard.measure import main

if __name__ == "__main__":
    main()
