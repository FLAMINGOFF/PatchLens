"""Export the recorded CycloneDX JSON SBOMs from Maturin wheels."""

import argparse
import base64
import csv
import hashlib
import io
import json
import lzma
import re
import stat
import sys
import zipfile
import zlib
from collections.abc import Sequence
from email.parser import BytesHeaderParser
from pathlib import Path
from typing import NoReturn

_BASENAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*")


def _members(archive: zipfile.ZipFile) -> dict[str, zipfile.ZipInfo]:
    members: dict[str, zipfile.ZipInfo] = {}
    for member in archive.infolist():
        raw = member.orig_filename
        path = raw.removesuffix("/")
        if (
            raw != member.filename
            or any(character in raw for character in ("\\", ":", "\x00"))
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise ValueError(f"unsafe archive path {raw!r}")
        if path in members:
            raise ValueError(f"duplicate archive path {path!r}")
        members[path] = member
    return members


def _ordinary_file(member: zipfile.ZipInfo) -> None:
    file_type = stat.S_IFMT(member.external_attr >> 16)
    is_special = file_type not in (0, stat.S_IFREG)
    if member.is_dir() or member.external_attr & 0x10 or is_special:
        raise ValueError(f"expected an ordinary archive file: {member.filename}")


def _dist_info(
    wheel: Path, archive: zipfile.ZipFile, members: dict[str, zipfile.ZipInfo]
) -> str:
    filename = wheel.name
    pieces = filename.removesuffix(".whl").split("-")
    if (
        not filename.endswith(".whl")
        or not _BASENAME.fullmatch(filename)
        or len(pieces) not in (5, 6)
        or not all(pieces)
    ):
        raise ValueError(f"invalid wheel filename {filename!r}")
    distribution, version = pieces[:2]
    root = f"{distribution}-{version}.dist-info"

    wheel_records = {
        path
        for path in members
        if path.endswith(".dist-info/WHEEL") and path.count("/") == 1
    }
    if wheel_records != {f"{root}/WHEEL"}:
        raise ValueError(f"expected wheel metadata under {root}")

    wheel_record = members[f"{root}/WHEEL"]
    metadata_record = members.get(f"{root}/METADATA")
    if metadata_record is None:
        raise ValueError(f"missing {root}/METADATA")
    _ordinary_file(wheel_record)
    _ordinary_file(metadata_record)
    headers = BytesHeaderParser()
    wheel_headers = headers.parsebytes(archive.read(wheel_record))
    wheel_version = wheel_headers.get_all("Wheel-Version", [])
    if len(wheel_version) != 1 or not re.fullmatch(r"1\.[0-9]+", str(wheel_version[0])):
        raise ValueError("missing or unsupported Wheel-Version")
    metadata = headers.parsebytes(archive.read(metadata_record))
    names = metadata.get_all("Name", [])
    versions = metadata.get_all("Version", [])
    if (
        len(names) != 1
        or re.sub(r"[-_.]+", "_", str(names[0])).lower() != distribution.lower()
        or versions != [version]
    ):
        raise ValueError("wheel filename and METADATA identity differ")
    return root


def _record(
    archive: zipfile.ZipFile, member: zipfile.ZipInfo
) -> dict[str, tuple[str, str]]:
    _ordinary_file(member)
    record: dict[str, tuple[str, str]] = {}
    with archive.open(member) as binary:
        with io.TextIOWrapper(binary, encoding="utf-8", newline="") as text:
            for row in csv.reader(text, strict=True):
                if len(row) != 3 or not row[0]:
                    raise ValueError(f"invalid RECORD row {row!r}")
                path, digest, size = row
                if path in record:
                    raise ValueError(f"duplicate RECORD path {path!r}")
                record[path] = digest, size
    return record


def _unique_json_keys(items: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in items:
        if key in obj:
            raise ValueError(f"duplicate SBOM JSON key {key!r}")
        obj[key] = value
    return obj


def _invalid_constant(constant: str) -> NoReturn:
    raise ValueError(f"invalid SBOM JSON constant {constant}")


def _require_cyclonedx(contents: bytes, path: str) -> None:
    try:
        document = json.loads(
            contents,
            object_pairs_hook=_unique_json_keys,
            parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError) as error:
        raise ValueError(f"invalid SBOM JSON in {path}: {error}") from error
    if not isinstance(document, dict):
        raise ValueError(f"expected a CycloneDX JSON object in {path}")
    specification = document.get("specVersion")
    revision = document.get("version", 1)
    if (
        document.get("bomFormat") != "CycloneDX"
        or not isinstance(specification, str)
        or not re.fullmatch(r"[1-9][0-9]*\.[0-9]+", specification)
        or type(revision) is not int
        or revision < 1
    ):
        raise ValueError(f"invalid CycloneDX identifying fields in {path}")


def _wheel_sboms(wheel: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(wheel) as archive:
        members = _members(archive)
        root = _dist_info(wheel, archive, members)
        record_file = members.get(f"{root}/RECORD")
        if record_file is None:
            raise ValueError(f"missing {root}/RECORD")
        record = _record(archive, record_file)

        documents: dict[str, bytes] = {}
        for path, member in sorted(members.items()):
            parent, *parts = path.split("/")
            if not (parent.endswith(".dist-info") and parts and parts[0] == "sboms"):
                continue
            if parent == root and len(parts) == 1 and member.is_dir():
                continue
            if (
                parent != root
                or len(parts) != 2
                or not parts[1].endswith(".json")
                or not _BASENAME.fullmatch(parts[1])
            ):
                raise ValueError(f"invalid SBOM archive path {path!r}")
            _ordinary_file(member)
            digest, size = record.get(path, ("", ""))
            if (
                not size.isascii()
                or not size.isdecimal()
                or int(size) != member.file_size
            ):
                raise ValueError(f"missing or incorrect RECORD size for {path}")
            contents = archive.read(member)
            sha256 = base64.urlsafe_b64encode(hashlib.sha256(contents).digest())
            expected = "sha256=" + sha256.rstrip(b"=").decode("ascii")
            if digest != expected:
                raise ValueError(f"missing or incorrect RECORD SHA-256 for {path}")
            _require_cyclonedx(contents, path)
            documents[f"{wheel.name}.{parts[1]}"] = contents
    if not documents:
        raise ValueError(f"wheel contains no CycloneDX SBOMs under {root}/sboms")
    return documents


def extract_wheel_sboms(wheels: Sequence[Path], out: Path) -> list[Path]:
    """Validate all input wheels, then write the original SBOM bytes."""
    if not wheels:
        raise ValueError("at least one wheel is required")
    outputs: dict[str, tuple[str, bytes]] = {}
    for wheel in wheels:
        try:
            for name, contents in _wheel_sboms(wheel).items():
                key = name.casefold()
                if key in outputs:
                    raise ValueError(f"duplicate output filename {name!r}")
                outputs[key] = name, contents
        except (
            OSError,
            ValueError,
            RuntimeError,
            zipfile.BadZipFile,
            csv.Error,
            lzma.LZMAError,
            zlib.error,
        ) as error:
            raise ValueError(f"{wheel}: {error}") from error

    out.mkdir(parents=True, exist_ok=True)
    for entry in out.iterdir():
        if entry.name.casefold() in outputs:
            raise FileExistsError(f"output already exists: {entry}")

    created: list[Path] = []
    try:
        for name, contents in sorted(outputs.values()):
            target = out / name
            with target.open("xb") as stream:
                created.append(target)
                stream.write(contents)
    except OSError:
        for path in reversed(created):
            path.unlink(missing_ok=True)
        raise
    return created


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export wheel SBOMs / 导出 Wheel 的 SBOM"
    )
    parser.add_argument(
        "--out", type=Path, required=True, help="Output folder / 输出目录"
    )
    parser.add_argument("wheels", type=Path, nargs="+", help="Wheel files / Wheel 文件")
    args = parser.parse_args(argv)
    try:
        for path in extract_wheel_sboms(args.wheels, args.out):
            print(path)
    except (OSError, ValueError) as error:
        print(f"SBOM export failed / SBOM 导出失败: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
