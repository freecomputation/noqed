"""Create a deterministic isolated Python application from a reviewed checkout."""
import io
import stat
import zipfile
from pathlib import Path


def build():
    root = Path(__file__).resolve().parents[1]
    if root.is_file() and zipfile.is_zipfile(root):
        return root.read_bytes()
    files = {"__main__.py": b"from security_guardian.cli import main\nraise SystemExit(main())\n",
             "LICENSE": (root / "LICENSE").read_bytes()}
    for path in sorted((root / "security_guardian").glob("*.py")):
        if not path.is_file() or path.is_symlink():
            raise ValueError("Unexpected source path")
        content = path.read_bytes()
        compile(content, path.name, "exec")
        files[str(path.relative_to(root))] = content
    stream = io.BytesIO()
    stream.write(b"#!/usr/bin/python3 -I\n")
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in files.items():
            item = zipfile.ZipInfo(name)
            item.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(item, content)
    return stream.getvalue()
