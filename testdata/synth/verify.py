"""Verify generated artifacts and the intended binary changes in the noise controls."""

import argparse
import ctypes
import hashlib
import json
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

TARGETS = {
    "elf-x86_64-gcc": 62,
    "elf-x86_64-clang": 62,
    "elf-aarch64": 183,
    "pe-x64": 0x8664,
}
NOISE_CALLS = {
    "compiler-options": ({"mix"}, {"mix"}),
    "function-layout": (
        {"patchlens_layout_first", "patchlens_layout_second"},
        {"patchlens_layout_first", "patchlens_layout_second"},
    ),
    "telemetry": (set(), {"wil_details_PatchLensLocalTelemetry"}),
    "stack-cookie": (set(), {"__stack_chk_fail"}),
    "version-metadata": (set(), set()),
    "inlining": ({"patchlens_inline_step"}, set()),
}
INSTRUCTIONS = re.compile(
    r"^[ \t]*[0-9a-f]+:[ \t]+([a-z][a-z0-9]*)[ \t]*(.*)$", re.MULTILINE
)
SYMBOL = re.compile(r"<([^@+>]+)")


def require(condition: bool, description: str) -> None:
    if not condition:
        raise ValueError(description)


def tool_output(*arguments: str) -> str:
    return subprocess.run(arguments, check=True, capture_output=True, text=True).stdout


def verify_manifest(directory: Path, truth: Path) -> int:
    cases = json.loads(truth.read_text(encoding="utf-8"))["cases"]
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    require(manifest["schema_version"] == 1, "unexpected manifest version")

    expected = {}
    for case in cases:
        case_id = case["id"]
        for target in TARGETS:
            for side in ("old", "new"):
                for symbols in ("debug", "stripped"):
                    key = (case_id, target, side, symbols)
                    stem = "/".join(key) + "/sample"
                    expected[stem + (".dll" if target == "pe-x64" else ".so")] = key
                    if target == "pe-x64" and symbols == "debug":
                        expected[stem + ".pdb"] = key

    records = manifest["artifacts"]
    require(
        [entry["path"] for entry in records] == sorted(expected),
        "manifest paths differ from the expected case and target matrix",
    )
    files = sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() and path.suffix in {".so", ".dll", ".pdb"}
    )
    require(files == sorted(expected), "generated files differ from the manifest")
    for record in records:
        relative = record["path"]
        metadata = tuple(
            record[key] for key in ("case_id", "target", "side", "symbols")
        )
        require(
            metadata == expected[relative],
            f"incorrect artifact metadata for {relative}",
        )
        path = directory / relative
        binary = path.read_bytes()
        require(
            hashlib.sha256(binary).hexdigest() == record["sha256"],
            f"hash mismatch for {relative}",
        )
        target, symbols = record["target"], record["symbols"]
        if path.suffix == ".so":
            require(
                binary.startswith(b"\x7fELF\x02\x01"),
                f"invalid ELF64 header in {relative}",
            )
            require(
                int.from_bytes(binary[18:20], "little") == TARGETS[target],
                f"wrong architecture in {relative}",
            )
            sections = tool_output("readelf", "--wide", "--sections", str(path))
            for section in (".debug_info", ".symtab"):
                present = (
                    re.search(rf"\]\s+{re.escape(section)}\s", sections) is not None
                )
                require(
                    present == (symbols == "debug"),
                    f"unexpected {section} in {relative}",
                )
        elif path.suffix == ".dll":
            pe_header = int.from_bytes(binary[60:64], "little")
            require(
                binary.startswith(b"MZ")
                and binary[pe_header : pe_header + 4] == b"PE\0\0",
                f"invalid PE header in {relative}",
            )
            require(
                int.from_bytes(binary[pe_header + 4 : pe_header + 6], "little")
                == TARGETS[target],
                f"wrong PE architecture in {relative}",
            )
            require(
                (b"RSDS" in binary) == (symbols == "debug"),
                f"unexpected PDB reference in {relative}",
            )
        else:
            require(
                binary.startswith(b"Microsoft C/C++ MSF 7.00"),
                f"invalid PDB header in {relative}",
            )
    return len(records)


def verify_noise(directory: Path) -> None:
    inputs = (0, 1, 15, 16, 31, 32, 127, 255, 0xFFFF, 0xFFFFFFFF)
    for case_id, expected_calls in NOISE_CALLS.items():
        values = []
        files = []
        instructions = []
        for side, calls in zip(("old", "new"), expected_calls, strict=True):
            path = directory / case_id / "elf-x86_64-gcc" / side / "debug/sample.so"
            files.append(path)
            disassembly = tool_output(
                "objdump",
                "-d",
                "--no-show-raw-insn",
                "--disassemble=patchlens_case",
                str(path),
            )
            trace = INSTRUCTIONS.findall(disassembly)
            instructions.append(trace)
            require(bool(trace), f"no instructions for {case_id} {side}")
            targets = {
                target
                for mnemonic, operands in trace
                if mnemonic in {"call", "callq", "jmp", "jmpq"}
                for target in SYMBOL.findall(operands)
                if target != "patchlens_case"
            }
            require(
                targets == calls, f"unexpected calls for {case_id} {side}: {targets}"
            )
            branches = sum(
                mnemonic.startswith("j") and mnemonic not in {"jmp", "jmpq"}
                for mnemonic, _ in trace
            )
            require(
                branches == int(case_id == "stack-cookie" and side == "new"),
                f"unexpected conditional branches for {case_id} {side}",
            )

            # Execute only the small shared libraries compiled from this directory's source.
            case = ctypes.CDLL(str(path)).patchlens_case
            case.argtypes = [ctypes.c_uint]
            case.restype = ctypes.c_uint
            values.append([case(value) for value in inputs])
        require(values[0] == values[1], f"behavior changed in noise control {case_id}")

        if case_id == "compiler-options":
            before, after = (
                any(
                    mnemonic == "push" and operands == "%rbp"
                    for mnemonic, operands in trace
                )
                for trace in instructions
            )
            require(
                not before and after,
                "compiler-options did not enable the frame pointer",
            )
        elif case_id == "function-layout":
            symbols = [tool_output("nm", "--numeric-sort", str(path)) for path in files]
            first, second = "patchlens_layout_first", "patchlens_layout_second"
            require(
                symbols[0].index(first) < symbols[0].index(second)
                and symbols[1].index(first) > symbols[1].index(second),
                "function-layout did not reverse the two functions",
            )
        elif case_id == "version-metadata":
            for path, version in zip(files, (b"1.0.0", b"1.0.1"), strict=True):
                require(
                    b"PATCHLENS_SYNTH_VERSION=" + version in path.read_bytes(),
                    f"version metadata missing from {path}",
                )
            with TemporaryDirectory() as scratch:
                code = []
                for index, path in enumerate(files):
                    text = Path(scratch) / f"text-{index}"
                    copy = Path(scratch) / f"copy-{index}.so"
                    tool_output(
                        "objcopy",
                        "--dump-section",
                        f".text={text}",
                        str(path),
                        str(copy),
                    )
                    code.append(text.read_bytes())
            require(code[0] == code[1], "version-metadata changed the code bytes")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    count = verify_manifest(directory, Path(__file__).with_name("truth.json"))
    verify_noise(directory)
    print(f"Verified {count} artifacts and {len(NOISE_CALLS)} noise controls.")


if __name__ == "__main__":
    main()
