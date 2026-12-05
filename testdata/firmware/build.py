"""Build the two small firmware images used by the firmware unpacking tests.

Each image is a short vendor header followed by a SquashFS 4 root file system.
The headers have different lengths, so the file system starts at a different
offset in each version, as it often does in real firmware updates. The ELF
files hold only headers and metadata sections, with no executable code.

Run: python3 -I testdata/firmware/build.py testdata/firmware
Requires mksquashfs from squashfs-tools 4.4 or later.
"""

import argparse
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HEADER_MAGIC = b"PLFWTEST"


def elf(label: str) -> bytes:
    """Return a 64-bit x86-64 ELF file with a build ID derived from its label."""
    build_id = label.encode().ljust(20, b"\0")[:20]
    note = struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id
    sections = [
        (".comment", 1, f"PatchLens firmware fixture {label}\0".encode()),
        (".note.gnu.build-id", 7, note),
    ]
    names = b"\0" + b"".join(
        name.encode() + b"\0" for name in [".shstrtab", *(item[0] for item in sections)]
    )
    payload = bytearray(64)
    headers = bytearray(64)
    for name, kind, data in [(".shstrtab", 3, names), *sections]:
        headers += struct.pack(
            "<IIQQQQIIQQ",
            names.index(name.encode() + b"\0"),
            kind,
            0,
            0,
            len(payload),
            len(data),
            0,
            0,
            1,
            0,
        )
        payload += data
    payload[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01",
        3,
        62,
        1,
        0,
        0,
        len(payload),
        0,
        64,
        0,
        0,
        64,
        len(sections) + 2,
        1,
    )
    return bytes(payload + headers)


ROOTS: dict[str, dict[str, bytes | str]] = {
    "fw-v1.bin": {
        "bin/httpd": elf("httpd 1.0"),
        "bin/same": elf("same"),
        "bin/sh": "httpd",
        "lib/libcfg.so.1": elf("libcfg 1"),
        "lib/libold.so": elf("libold"),
        "etc/version": b"1.0\n",
        "etc/motd": b"PatchLens test firmware\n",
    },
    "fw-v2.bin": {
        "bin/httpd": elf("httpd 1.1"),
        "bin/same": elf("same"),
        "bin/sh": "httpd",
        "bin/updated": elf("updated"),
        "lib/libcfg.so.1": elf("libcfg 1"),
        "etc/version": b"1.1\n",
        "etc/motd": b"PatchLens test firmware\n",
    },
}
HEADER_SIZES = {"fw-v1.bin": 0x400, "fw-v2.bin": 0x800}


def build(out: Path) -> None:
    mksquashfs = shutil.which("mksquashfs")
    if mksquashfs is None:
        raise SystemExit("mksquashfs was not found; install squashfs-tools")
    out.mkdir(parents=True, exist_ok=True)
    for image, files in ROOTS.items():
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "root"
            for name, content in sorted(files.items()):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(content, str):
                    os.symlink(content, path)
                else:
                    path.write_bytes(content)
                    path.chmod(0o755 if content.startswith(b"\x7fELF") else 0o644)
            for directory in [root, *root.rglob("*")]:
                if directory.is_dir() and not directory.is_symlink():
                    directory.chmod(0o755)
            filesystem = Path(work) / "rootfs.squashfs"
            subprocess.run(
                [
                    mksquashfs,
                    str(root),
                    str(filesystem),
                    "-noappend",
                    "-no-xattrs",
                    "-all-root",
                    "-all-time",
                    "0",
                    "-mkfs-time",
                    "0",
                    "-comp",
                    "gzip",
                    "-b",
                    "4096",
                    "-processors",
                    "1",
                    "-quiet",
                    "-no-progress",
                ],
                check=True,
            )
            header = HEADER_MAGIC + image.encode()
            header = header.ljust(HEADER_SIZES[image], b"\xa5")
            (out / image).write_bytes(header + filesystem.read_bytes())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("out", type=Path)
    build(parser.parse_args().out)


if __name__ == "__main__":
    main()
