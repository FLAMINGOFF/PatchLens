import base64
import csv
import hashlib
import io
import stat
import subprocess
import sys
import unittest
import warnings
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.extract_wheel_sboms import extract_wheel_sboms

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_wheel_sboms.py"
_WHEEL = "example_tools-1.2.3-cp311-abi3-manylinux_2_28_x86_64.whl"
_OTHER = "example_tools-1.2.3-cp311-abi3-win_amd64.whl"
_ROOT = "example_tools-1.2.3.dist-info"
_DOCUMENT = f"{_ROOT}/sboms/tool.cyclonedx.json"
_SBOM = b'{ "bomFormat" : "CycloneDX", "specVersion" : "1.5", "version" : 1 }\n'
_METADATA = b"Metadata-Version: 2.4\nName: Example-Tools\nVersion: 1.2.3\n"


def _row(path: str, contents: bytes) -> tuple[str, str, str]:
    checksum = base64.urlsafe_b64encode(hashlib.sha256(contents).digest())
    return path, "sha256=" + checksum.rstrip(b"=").decode("ascii"), str(len(contents))


def _write_wheel(
    path: Path,
    *,
    documents: tuple[tuple[str | zipfile.ZipInfo, bytes], ...] = ((_DOCUMENT, _SBOM),),
    rows: tuple[tuple[str, str, str], ...] | None = None,
    metadata: bytes = _METADATA,
) -> None:
    if rows is None:
        rows = tuple(
            _row(member if isinstance(member, str) else member.filename, contents)
            for member, contents in documents
        )
    record = io.StringIO()
    csv.writer(record, lineterminator="\n").writerows(
        (*rows, (f"{_ROOT}/RECORD", "", ""))
    )
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr(f"{_ROOT}/WHEEL", b"Wheel-Version: 1.0\n")
        wheel.writestr(f"{_ROOT}/METADATA", metadata)
        wheel.writestr(f"{_ROOT}/RECORD", record.getvalue())
        for name, contents in documents:
            wheel.writestr(name, contents)


class ExtractWheelSbomsTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = self.enterContext(TemporaryDirectory())
        self.work = Path(directory)
        self.wheel = self.work / _WHEEL
        self.out = self.work / "out"

    def test_exports_exact_bytes_for_each_platform(self) -> None:
        extra = _SBOM.rstrip() + b"\n\n"
        _write_wheel(
            self.wheel, documents=((_DOCUMENT, _SBOM), (f"{_ROOT}/sboms/a.json", extra))
        )
        other = self.work / _OTHER
        _write_wheel(other)

        written = extract_wheel_sboms([other, self.wheel], self.out)

        self.assertEqual(
            [path.name for path in written],
            [
                f"{_WHEEL}.a.json",
                f"{_WHEEL}.tool.cyclonedx.json",
                f"{_OTHER}.tool.cyclonedx.json",
            ],
        )
        self.assertEqual([path.read_bytes() for path in written], [extra, _SBOM, _SBOM])

    def test_rejects_wrong_or_missing_record_entries_before_writing_any_wheel(
        self,
    ) -> None:
        _write_wheel(self.wheel)
        other = self.work / _OTHER
        _, digest, size = _row(_DOCUMENT, _SBOM)
        for rows, error in (
            ((), "RECORD size"),
            (((_DOCUMENT, digest, "1"),), "RECORD size"),
            (((_DOCUMENT, "sha256=invalid", size),), "RECORD SHA-256"),
            (
                ((_DOCUMENT, digest, size), (_DOCUMENT, digest, size)),
                "duplicate RECORD",
            ),
        ):
            with self.subTest(rows=rows):
                _write_wheel(other, rows=rows)
                with self.assertRaisesRegex(ValueError, error):
                    extract_wheel_sboms([self.wheel, other], self.out)
                self.assertFalse(self.out.exists())

    def test_rejects_nested_unrelated_unsafe_and_duplicate_zip_paths(self) -> None:
        for member, error in (
            (f"{_ROOT}/sboms/nested/a.json", "invalid SBOM archive path"),
            ("another-1.dist-info/sboms/a.json", "invalid SBOM archive path"),
            (f"{_ROOT}/sboms/../a.json", "unsafe archive path"),
            (f"{_ROOT}/sboms/dir\\a.json", "unsafe archive path"),
            (f"{_ROOT}/sboms/.hidden.json", "invalid SBOM archive path"),
            (_DOCUMENT, "duplicate archive path"),
        ):
            with self.subTest(member=member):
                # ZipInfo normally normalizes backslashes on Windows. Set the
                # raw spelling so the malformed archive is identical there.
                entry = zipfile.ZipInfo(member)
                entry.filename = member
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", "Duplicate name", UserWarning)
                    _write_wheel(
                        self.wheel, documents=((_DOCUMENT, _SBOM), (entry, _SBOM))
                    )
                with self.assertRaisesRegex(ValueError, error):
                    extract_wheel_sboms([self.wheel], self.out)
                self.assertFalse(self.out.exists())

    def test_rejects_zip_symlink(self) -> None:
        link = zipfile.ZipInfo(_DOCUMENT)
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        _write_wheel(self.wheel, documents=((link, _SBOM),))

        with self.assertRaisesRegex(ValueError, "ordinary archive file"):
            extract_wheel_sboms([self.wheel], self.out)

    def test_checks_wheel_metadata_identity_and_presence_of_sboms(self) -> None:
        _write_wheel(self.wheel, metadata=_METADATA.replace(b"1.2.3", b"2.3.4"))
        with self.assertRaisesRegex(ValueError, "METADATA identity differ"):
            extract_wheel_sboms([self.wheel], self.out)

        _write_wheel(self.wheel, documents=())
        with self.assertRaisesRegex(ValueError, "no CycloneDX SBOMs"):
            extract_wheel_sboms([self.wheel], self.out)

    def test_requires_valid_cyclonedx_json_even_with_matching_record(self) -> None:
        for contents, error in (
            (b"not JSON", "invalid SBOM JSON"),
            (b"[]", "CycloneDX JSON object"),
            (_SBOM.replace(b"CycloneDX", b"SPDX"), "CycloneDX identifying fields"),
            (_SBOM.replace(b'"1.5"', b"1.5"), "CycloneDX identifying fields"),
            (_SBOM.replace(b": 1 }", b": true }"), "CycloneDX identifying fields"),
            (
                _SBOM.replace(b": 1 }", b': 1, "version": 2 }'),
                "duplicate SBOM JSON key",
            ),
        ):
            with self.subTest(contents=contents):
                _write_wheel(self.wheel, documents=((_DOCUMENT, contents),))
                with self.assertRaisesRegex(ValueError, error):
                    extract_wheel_sboms([self.wheel], self.out)

    def test_existing_output_and_duplicate_wheel_basenames_are_rejected(self) -> None:
        other = self.work / _OTHER
        _write_wheel(self.wheel)
        _write_wheel(other)
        self.out.mkdir()
        # An existing later-sorted path must block the entire batch.
        existing = self.out / f"{_OTHER}.tool.cyclonedx.json"
        existing.write_bytes(b"preserve me")
        with self.assertRaisesRegex(FileExistsError, "output already exists"):
            extract_wheel_sboms([self.wheel, other], self.out)
        self.assertEqual(list(self.out.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b"preserve me")

        same_name = self.work / "other" / _WHEEL
        same_name.parent.mkdir()
        _write_wheel(same_name)
        with self.assertRaisesRegex(ValueError, "duplicate output filename"):
            extract_wheel_sboms([self.wheel, same_name], self.out)

    def test_direct_cli(self) -> None:
        _write_wheel(self.wheel)
        out = self.work / "导出"
        arguments = [
            sys.executable,
            str(_SCRIPT),
            "--out",
            str(out),
            str(self.wheel),
        ]
        result = subprocess.run(
            arguments, capture_output=True, encoding="utf-8", check=True
        )
        self.assertEqual(
            result.stdout.splitlines(),
            [str(out / f"{_WHEEL}.tool.cyclonedx.json")],
        )

        repeated = subprocess.run(
            arguments, capture_output=True, encoding="utf-8", check=False
        )
        self.assertEqual(repeated.returncode, 1)
        self.assertIn("SBOM export failed / SBOM 导出失败", repeated.stderr)


if __name__ == "__main__":
    unittest.main()
