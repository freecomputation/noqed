"""Build a deterministic, standalone zip application, without any external packages."""
import os
import stat
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    out = ROOT / "build"
    out.mkdir(exist_ok=True)
    files = {"__main__.py": b"from noqed_core.cli import main\nraise SystemExit(main())\n",
             "LICENSE": (ROOT / "LICENSE").read_bytes()}
    for path in sorted((ROOT / "noqed_core").glob("*.py")):
        files[str(path.relative_to(ROOT))] = path.read_bytes()
    with tempfile.TemporaryDirectory(dir=out) as temp:
        staging = Path(temp) / "noqed"
        with staging.open("wb") as stream:
            stream.write(b"#!/usr/bin/python3 -I\n")
            with zipfile.ZipFile(stream, "w") as archive:
                for name, content in files.items():
                    item = zipfile.ZipInfo(name)
                    item.external_attr = (stat.S_IFREG | 0o644) << 16
                    archive.writestr(item, content)
        staging.chmod(0o755)
        os.replace(staging, out / "noqed")
    print("Built build/noqed")


if __name__ == "__main__":
    main()
