"""Build the same single-file application used by the system installer."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from security_guardian.bundle import build


def main():
    out = ROOT / "build"
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        staging = Path(temp) / "security-guardian"
        staging.write_bytes(build())
        staging.chmod(0o755)
        os.replace(staging, out / "security-guardian")
    print("Built build/security-guardian")


if __name__ == "__main__":
    main()
