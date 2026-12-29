"""Build the same single-file application used by the system installer."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from noqed_core.bundle import build


def main():
    out = ROOT / "build"
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        staging = Path(temp) / "noqed"
        staging.write_bytes(build())
        staging.chmod(0o755)
        os.replace(staging, out / "noqed")
    print("Built build/noqed")


if __name__ == "__main__":
    main()
