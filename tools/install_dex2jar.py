"""Install a verified local dex-tools 2.4.35 copy into the current venv."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Absolute dex-tools root with lib/")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from fxapk.core.dex2jar_runtime import install_venv_dex2jar

    result = install_venv_dex2jar(args.source)
    print(f"Verified and installed dex-tools 2.4.35 in {result}")


if __name__ == "__main__":
    main()
