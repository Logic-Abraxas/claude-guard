"""Isolated-mode (-I) trusted entrypoint for Claude Windows Guard launcher."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from guard.launcher import main

if __name__ == "__main__":
    main()
