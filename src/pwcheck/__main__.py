"""Allow running the tool with ``python -m pwcheck``."""

import sys

from pwcheck.cli import main

if __name__ == "__main__":
    sys.exit(main())
