import hashlib
import json
import shutil
import sqlite3
import struct
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest
from patchlens import _core
from patchlens.api import analyze_file, diff
from patchlens.backends.binexport import BinExportBackend
from patchlens.backends.binexport._import import BinExportInputError, import_binexport
from patchlens.backends.binexport._proto import (
    BinExportFormatError,
    parse_binexport,
)
from patchlens.bench.metrics import Match, measure
from patchlens.cli import app
from patchlens.config import resolve_settings
from patchlens.plx import create_plx
from patchlens.session import _read_database
from typer.testing import CliRunner

FIXTURES = Path(__file__).resolve().parents[1] / "testdata/fixtures/binexport"
_BASE = 0x180000000

# Wire format helpers -------------------------------------------------------


def _varint(value: int) -> bytes:
    value &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _int(number: int, value: int) -> bytes:
    return _varint(number << 3) + _varint(value)


def _bytes(number: int, value: bytes | str) -> bytes:
    data = value.encode() if isinstance(value, str) else value
    return _varint(number << 3 | 2) + _varint(len(data)) + data


def _packed(number: int, values: Iterable[int]) -> bytes:
    return _bytes(number, b"".join(_varint(value) for value in values))


def _message(*fields: bytes) -> bytes:
    return b"".join(fields)


# A tiny PE32+ image with two functions, and its BinExport2 description ------

_CODE = bytes.fromhex(
    "85c9"
    "7403"
    "31c0"
    "c3"  # 0x1000: test ecx, ecx; jz 0x1007; xor eax, eax; ret
    "b801000000"
    "c3"  # 0x1007: mov eax, 1; ret
    + "90"
    * 3  # padding
    + "e8ebffffff"
    "c3"  # 0x1010: call 0x1000; ret
)


def _pe(code: bytes = _CODE) -> bytes:
    header = bytearray(0x200)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x44, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    optional = 0x58
    struct.pack_into("<H", header, optional, 0x20B)
    struct.pack_into("<Q", header, optional + 24, _BASE)
    struct.pack_into("<II", header, optional + 32, 0x1000, 0x200)
    struct.pack_into("<I", header, optional + 108, 16)
    section = optional + 240
    header[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", header, section + 8, len(code), 0x1000, 0x200, 0x200)
    struct.pack_into("<I", header, section + 36, 0x60000020)
    return bytes(header) + code.ljust(0x200, b"\0")


def _binexport(*, executable_id: str = "", name: str = "tiny.dll") -> bytes:
    mnemonics = ["test", "jz", "xor", "ret", "mov", "call"]
    expressions = [
        _message(_int(1, 5), _bytes(2, "ecx")),  # 0
        _message(_int(1, 2), _int(3, _BASE + 0x1007)),  # 1
        _message(_int(1, 5), _bytes(2, "eax")),  # 2
        _message(_int(1, 2), _int(3, 1)),  # 3
        _message(_int(1, 2), _int(3, _BASE + 0x1000)),  # 4
    ]
    operands = [
        _packed(1, [0]),  # ecx
        _packed(1, [1]),  # block target
        _packed(1, [2]),  # eax
        _packed(1, [3]),  # 1
        _packed(1, [4]),  # function target
    ]
    instructions = [
        # Unpacked repeated operand indices and an omitted default mnemonic.
        _message(
            _int(1, _BASE + 0x1000),
            _bytes(5, bytes.fromhex("85c9")),
            _int(4, 0),
            _int(4, 0),
        ),
        _message(_int(3, 1), _int(4, 1), _bytes(5, bytes.fromhex("7403"))),
        _message(_int(3, 2), _packed(4, [2, 2]), _bytes(5, bytes.fromhex("31c0"))),
        _message(_int(3, 3), _bytes(5, b"\xc3")),
        _message(
            _int(1, _BASE + 0x1007),
            _int(3, 4),
            _packed(4, [2, 3]),
            _bytes(5, bytes.fromhex("b801000000")),
        ),
        _message(_int(3, 3), _bytes(5, b"\xc3")),
        _message(
            _int(1, _BASE + 0x1010),
            _int(2, _BASE + 0x1000),
            _int(3, 5),
            _packed(4, [4]),
            _bytes(5, bytes.fromhex("e8ebffffff")),
        ),
        _message(_int(3, 3), _bytes(5, b"\xc3")),
    ]
    blocks = [
        _message(_bytes(1, _message(_int(1, 0), _int(2, 2)))),
        _message(_bytes(1, _message(_int(1, 2), _int(2, 4)))),
        _message(_bytes(1, _message(_int(1, 4), _int(2, 6)))),
        _message(_bytes(1, _message(_int(1, 6), _int(2, 8)))),
    ]
    graphs = [
        _message(
            _packed(1, [0, 1, 2]),
            _int(3, 0),
            _bytes(2, _message(_int(1, 0), _int(2, 2), _int(3, 1))),
            _bytes(2, _message(_int(1, 0), _int(2, 1), _int(3, 2))),
        ),
        _message(_int(1, 3), _int(3, 3)),
    ]
    call_graph = _message(
        _bytes(1, _message(_int(1, _BASE + 0x1000))),
        _bytes(1, _message(_int(1, _BASE + 0x1010), _bytes(3, "tiny_entry"))),
        _bytes(2, _message(_int(1, 1), _int(2, 0))),
    )
    sections = (
        _message(_int(1, _BASE), _int(2, 0x200), _int(3, 1)),
        _message(_int(1, _BASE + 0x1000), _int(2, 0x200), _int(3, 1), _int(5, 1)),
    )
    return _message(
        _bytes(
            1,
            _message(
                _bytes(1, name),
                _bytes(2, executable_id),
                _bytes(3, "x86-64"),
                _int(4, 1),
            ),
        ),
        *(_bytes(2, item) for item in expressions),
        *(_bytes(3, item) for item in operands),
        *(_bytes(4, _bytes(1, item)) for item in mnemonics),
        *(_bytes(5, item) for item in instructions),
        *(_bytes(6, item) for item in blocks),
        *(_bytes(7, item) for item in graphs),
        _bytes(8, call_graph),
        *(_bytes(13, item) for item in sections),
        _bytes(99, b"unknown field"),
    )


def _rows(plx: Path, query: str) -> list[tuple[object, ...]]:
    with closing(sqlite3.connect(plx)) as db:
        return db.execute(query).fetchall()


def test_decoder_reads_proto2_fields_and_rejects_damage() -> None:
    export = parse_binexport(_binexport(executable_id="ab" * 32))
    assert export.meta.architecture_name == "x86-64"
    assert export.mnemonics[export.instructions[0].mnemonic_index] == "test"
    assert export.instructions[0].operand_indices == [0, 0]
    assert export.instructions[1].address is None
    assert export.basic_blocks[0] == [(0, 2)]
    assert export.flow_graphs[1].basic_blocks == [3]
    assert export.calls == [(1, 0)]
    assert export.sections[1].executable and not export.sections[0].executable

    data = _binexport()
    for damaged, message in (
        (data[:-3], "truncated"),
        (b"\x0b", "unsupported wire type"),
        (b"\x00", "field number zero"),
        (_bytes(1, _bytes(1, b"\xff")), "UTF-8"),
    ):
        with pytest.raises(BinExportFormatError, match=message):
            parse_binexport(damaged)


def test_import_aligns_with_the_binary_and_normalizes_operands(tmp_path: Path) -> None:
    image = _pe()
    binary = tmp_path / "tiny.dll"
    binary.write_bytes(image)
    source = tmp_path / "tiny.dll.BinExport"
    source.write_bytes(_binexport(executable_id=hashlib.sha256(image).hexdigest()))
    plx = tmp_path / "tiny.plx"
    result = import_binexport(source, plx, binary=binary)
    assert (result.image_base, result.image_base_source) == (_BASE, "binary")
    assert _core.validate_plx(str(plx)) == []
    assert _rows(
        plx, "SELECT format, arch, bits, image_base, file_size FROM program"
    ) == [("pe", "x86_64", 64, _BASE, len(image))]
    assert _rows(
        plx, "SELECT id, entry_rva, name, name_source, n_blocks, n_insns FROM function"
    ) == [
        (1, 0x1000, None, "inferred", 3, 6),
        (2, 0x1010, "tiny_entry", "inferred", 1, 2),
    ]
    assert _rows(plx, "SELECT rva, operands, norm FROM insn ORDER BY rva") == [
        (0x1000, "ecx, ecx", "test ecx ecx"),
        (0x1002, "0x180001007", "jz bb:2"),
        (0x1004, "eax, eax", "xor eax eax"),
        (0x1006, "", "ret"),
        (0x1007, "eax, 0x1", "mov eax 0x1"),
        (0x100C, "", "ret"),
        (0x1010, "0x180001000", "call fn:1"),
        (0x1015, "", "ret"),
    ]
    edges = _rows(
        plx,
        """SELECT s.start_rva, d.start_rva, kind FROM edge
           JOIN block AS s ON s.id = src_block JOIN block AS d ON d.id = dst_block
           ORDER BY 1, 2""",
    )
    assert edges == [(0x1000, 0x1004, "false"), (0x1000, 0x1007, "true")]
    assert _rows(plx, "SELECT caller_id, site_rva, callee_id, kind FROM call") == [
        (2, 0x1010, 1, "direct")
    ]
    assert _rows(plx, "SELECT flags FROM block ORDER BY start_rva") == [
        (1,),
        (2,),
        (2,),
        (3,),
    ]
    assert ("const", "0x1") in _rows(plx, "SELECT kind, value FROM ref")
    assert _rows(
        plx, "SELECT key FROM meta WHERE key = 'backend' AND value = 'binexport'"
    )

    # Without the binary, the lowest loaded section gives the same addresses.
    alone = tmp_path / "alone" / "tiny.dll.BinExport"
    alone.parent.mkdir()
    alone.write_bytes(source.read_bytes())
    result = import_binexport(alone, tmp_path / "alone.plx")
    assert (result.image_base, result.image_base_source) == (_BASE, "sections")
    assert _rows(tmp_path / "alone.plx", "SELECT format, file_size FROM program") == [
        ("pe", 0)
    ]
    assert _rows(tmp_path / "alone.plx", "SELECT entry_rva FROM function") == [
        (0x1000,),
        (0x1010,),
    ]


def _jumps_binexport() -> bytes:
    """Three functions that leave by jumps and by a non-returning import."""
    target, iat = _BASE + 0x1010, _BASE + 0x2000
    expressions = [
        _message(_int(1, 2), _int(3, target)),  # 0
        _message(_int(1, 5), _bytes(2, "eax")),  # 1
        _message(_int(1, 2), _int(3, iat)),  # 2
    ]
    instructions = [
        # 0x1000: jmp 0x1010 starts the function.
        _message(
            _int(1, _BASE + 0x1000),
            _int(2, target),
            _int(3, 0),
            _packed(4, [0]),
            _bytes(5, bytes.fromhex("eb0e")),
        ),
        # 0x1002: xor eax, eax; jmp 0x1010 shares the callee's return.
        _message(
            _int(1, _BASE + 0x1002),
            _int(3, 1),
            _packed(4, [1, 1]),
            _bytes(5, bytes.fromhex("31c0")),
        ),
        _message(
            _int(2, target),
            _int(3, 0),
            _packed(4, [0]),
            _bytes(5, bytes.fromhex("e907000000")),
        ),
        # 0x1010: call [ExitProcess] does not return.
        _message(
            _int(1, target),
            _int(2, iat),
            _int(3, 2),
            _packed(4, [2]),
            _bytes(5, bytes.fromhex("ff15ea0f0000")),
        ),
    ]
    blocks = [(0, 1), (1, 3), (3, 4)]
    vertices = [
        _message(_int(1, _BASE + 0x1000)),
        _message(_int(1, _BASE + 0x1002)),
        _message(_int(1, target)),
        _message(_int(1, iat), _int(2, 2), _bytes(3, "ExitProcess")),
    ]
    call_graph = _message(
        *(_bytes(1, vertex) for vertex in vertices),
        *(
            _bytes(2, _message(_int(1, source), _int(2, 2 if source < 2 else 3)))
            for source in range(3)
        ),
    )
    return _message(
        _bytes(1, _message(_bytes(1, "jumps.dll"), _bytes(3, "x86-64"))),
        *(_bytes(2, item) for item in expressions),
        *(_bytes(3, _packed(1, [index])) for index in range(3)),
        *(_bytes(4, _bytes(1, item)) for item in ("jmp", "xor", "call")),
        *(_bytes(5, item) for item in instructions),
        *(
            _bytes(6, _bytes(1, _message(_int(1, begin), _int(2, end))))
            for begin, end in blocks
        ),
        *(
            _bytes(7, _message(_int(1, index), _int(3, index)))
            for index in range(len(blocks))
        ),
        _bytes(8, call_graph),
        _bytes(13, _message(_int(1, _BASE + 0x1000), _int(2, 0x1000), _int(5, 1))),
    )


def test_import_follows_ghidra_for_jumps_and_non_returning_calls(
    tmp_path: Path,
) -> None:
    source = tmp_path / "jumps.dll.BinExport"
    source.write_bytes(_jumps_binexport())
    plx = tmp_path / "jumps.plx"
    import_binexport(source, plx)
    assert _core.validate_plx(str(plx)) == []
    # A jump that starts a function stays a tail call. A later jump to another
    # function becomes a call that does not return, as Ghidra's shared returns.
    assert _rows(
        plx,
        """SELECT site_rva, callee_id, callee_ext, kind FROM call
           ORDER BY site_rva""",
    ) == [
        (0x1000, 3, None, "tail"),
        (0x1004, 3, None, "direct"),
        (0x1010, None, "<EXTERNAL>!ExitProcess", "import"),
    ]
    assert _rows(plx, "SELECT start_rva, flags FROM block ORDER BY start_rva") == [
        (0x1000, 1),
        (0x1002, 9),
        (0x1010, 9),
    ]
    assert _rows(plx, "SELECT norm FROM insn WHERE rva = 0x1010") == [
        ("call imp:<EXTERNAL>!ExitProcess",)
    ]


def test_import_rejects_a_different_binary_and_bad_input(tmp_path: Path) -> None:
    binary = tmp_path / "tiny.dll"
    binary.write_bytes(_pe())
    source = tmp_path / "tiny.dll.BinExport"
    source.write_bytes(_binexport(executable_id="00" * 32))
    with pytest.raises(BinExportInputError, match="different binary"):
        import_binexport(source, tmp_path / "out.plx", binary=binary)

    # Without a recorded hash, the bytes decide whether the binary belongs.
    source.write_bytes(_binexport())
    binary.write_bytes(_pe(_CODE.replace(b"\x85\xc9", b"\x90\x90")))
    with pytest.raises(BinExportInputError, match="do not match"):
        import_binexport(source, tmp_path / "out.plx", binary=binary)

    runner = CliRunner()
    broken = tmp_path / "broken.BinExport"
    broken.write_bytes(b"\x0b")
    result = runner.invoke(
        app,
        ["analyze", str(broken), "--json"],
        env={"PATCHLENS_CACHE_DIR": str(tmp_path / "cache")},
    )
    assert result.exit_code == 2, result.output
    assert "not a BinExport2 file" in result.output


def test_binexport_backend_uses_sidecars_and_has_no_decompiler(tmp_path: Path) -> None:
    image = _pe()
    binary = tmp_path / "tiny.dll"
    binary.write_bytes(image)
    settings = resolve_settings(config={"cache_dir": str(tmp_path / "cache")})
    with pytest.raises(Exception, match="No BinExport file") as missing:
        analyze_file(binary, settings, backend="binexport")
    assert getattr(missing.value, "exit_code", None) == 2

    sidecar = tmp_path / "tiny.BinExport"
    sidecar.write_bytes(_binexport(executable_id=hashlib.sha256(image).hexdigest()))
    plx = analyze_file(binary, settings, backend="binexport")
    assert plx.parent.parent == (tmp_path / "cache" / "plx").resolve()
    assert _rows(plx, "SELECT file_size, image_base FROM program") == [
        (len(image), _BASE)
    ]
    assert analyze_file(binary, settings, backend="binexport") == plx

    direct = analyze_file(sidecar, settings)
    options = json.loads(
        str(
            _rows(direct, "SELECT value FROM meta WHERE key = 'analysis_options'")[0][0]
        )
    )
    # The sibling binary is found by the name recorded in the BinExport file.
    assert options["image_base_source"] == "binary"
    backend = BinExportBackend(tmp_path / "cache")
    with pytest.raises(Exception, match="no pseudocode"):
        backend.decompile(binary, plx, [0x1000], timeout_s=1)


def _fixture_plx(path: Path, sql: Path) -> Path:
    with create_plx(path) as db:
        db.executescript(sql.read_text(encoding="utf-8"))
    return path


def _match_f1(session: Path, truth: dict[str, Any]) -> float:
    old_labels = set(truth["old_labels"])
    new_labels = set(truth["new_labels"])
    with _read_database(session) as db:
        rows = db.execute(
            "SELECT old_rva, new_rva, similarity FROM function_match WHERE kind = 'matched'"
        ).fetchall()
    matches = [
        Match(old, new, similarity)
        for old, new, similarity in rows
        if old in old_labels or new in new_labels
    ]
    expected = {(old, new) for old, new in truth["expected"]}
    return measure(matches, expected, set()).match_f1


@pytest.mark.parametrize("stem", sorted(path.stem for path in FIXTURES.glob("*.json")))
def test_ghidra_binexport_fixture_matches_like_the_ghidra_backend(
    tmp_path: Path, stem: str
) -> None:
    truth = json.loads((FIXTURES / f"{stem}.json").read_text(encoding="utf-8"))
    exports = {
        side: next(FIXTURES.glob(f"{stem}-{side}.*.BinExport"))
        for side in ("old", "new")
    }
    config = {"cache_dir": str(tmp_path / "cache")}
    ghidra = diff(
        _fixture_plx(tmp_path / "old.plx", FIXTURES / f"{stem}-old-ghidra.sql"),
        _fixture_plx(tmp_path / "new.plx", FIXTURES / f"{stem}-new-ghidra.sql"),
        out=tmp_path / "ghidra.pldb",
        config=config,
    )
    imported = diff(
        exports["old"], exports["new"], out=tmp_path / "binexport.pldb", config=config
    )
    ghidra_f1 = _match_f1(ghidra.path, truth)
    binexport_f1 = _match_f1(imported.path, truth)
    assert abs(binexport_f1 - ghidra_f1) <= 0.02, (ghidra_f1, binexport_f1)

    # The binaries next to the BinExport files give the import its layout.
    for side, source in exports.items():
        plx = Path(tmp_path / "cache").resolve() / "plx" / _plx_name(source)
        assert _rows(plx, "SELECT sha256 FROM program") == [(truth["sha256"][side],)]
        options = json.loads(
            str(
                _rows(plx, "SELECT value FROM meta WHERE key = 'analysis_options'")[0][
                    0
                ]
            )
        )
        assert options["image_base_source"] == "binary"
        # Debug builds name functions from DWARF, like the Ghidra backend.
        sources = {row[0] for row in _rows(plx, "SELECT name_source FROM function")}
        assert ("dwarf" in sources) == (truth["symbols"] == "debug")
    candidates = imported.triage()
    assert candidates
    view = imported.function_diff(candidates[0])
    assert (view.pseudocode.old.status, view.pseudocode.new.status) == (
        "unavailable",
        "unavailable",
    )

    # A BinExport file alone still compares, with the recorded executable IDs.
    alone = tmp_path / "alone"
    alone.mkdir()
    for source in exports.values():
        shutil.copyfile(source, alone / source.name)
    session = diff(
        alone / exports["old"].name,
        alone / exports["new"].name,
        out=tmp_path / "alone.pldb",
        config={"cache_dir": str(tmp_path / "alone-cache")},
    )
    assert session.triage()
    for side, source in exports.items():
        plx = Path(tmp_path / "alone-cache").resolve() / "plx" / _plx_name(source)
        assert _rows(plx, "SELECT sha256 FROM program") == [(truth["sha256"][side],)]


def _plx_name(source: Path) -> str:
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    return f"{digest[:2]}/{digest}.plx"
