"""Isolated-mode (-I) trusted entrypoint for Claude Windows Guard daemon."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from guard.daemon import main

if __name__ == "__main__":
    main()
