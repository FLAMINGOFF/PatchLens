"""Build standalone synthetic analysis artifacts inside the toolchain image."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
TARGETS = {
    "elf-x86_64-gcc": ("gcc",),
    "elf-x86_64-clang": ("clang",),
    "elf-aarch64": ("clang", "--target=aarch64-linux-gnu"),
    "pe-x64": ("clang", "--target=x86_64-pc-windows-msvc"),
}
COMMON_FLAGS = (
    "-O2",
    "-g",
    "-ffreestanding",
    "-ffile-prefix-map=/src=/patchlens/src",
    "-ffile-prefix-map=/build=/patchlens/build",
)


def run(*command: str | Path) -> None:
    subprocess.run(command, check=True)


def compile_object(
    target: str, source: Path, output: Path, *, new: bool = False
) -> None:
    flags = list(COMMON_FLAGS)
    if target == "pe-x64":
        flags.append("-gcodeview")
        if source.name == "common.c":
            # Give even retained, uncalled helpers native PE unwind entries.
            flags.extend(("-fno-omit-frame-pointer", "-funwind-tables"))
    else:
        # Keep function boundaries available without DWARF, including leaf helpers.
        flags.extend(("-fPIC", "-fasynchronous-unwind-tables"))
    if source.stem == "compiler-options":
        flags.append("-fno-omit-frame-pointer" if new else "-fomit-frame-pointer")
    if source.stem == "function-layout" and target == "elf-x86_64-gcc":
        flags.append("-fno-toplevel-reorder")
    flags.append(
        "-fstack-protector-strong"
        if source.stem == "stack-cookie" and new
        else "-fno-stack-protector"
    )
    run(
        *TARGETS[target],
        *flags,
        f"-DPATCHLENS_NEW={int(new)}",
        "-c",
        source,
        "-o",
        output,
    )


def link_pair(
    target: str, common: Path, case: Path, directory: Path, exports: Path
) -> None:
    debug = directory / "debug"
    stripped = directory / "stripped"
    debug.mkdir(parents=True)
    stripped.mkdir()

    if target == "pe-x64":
        flags = (
            "lld-link",
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/NOIMPLIB",
            "/OPT:NOREF,NOICF",
            "/EXPORT:patchlens_case",
            "/Brepro",
        )
        run(
            *flags,
            "/DEBUG:FULL",
            f"/PDB:{debug / 'sample.pdb'}",
            "/PDBALTPATH:sample.pdb",
            f"/OUT:{debug / 'sample.dll'}",
            common,
            case,
        )
        run(*flags, f"/OUT:{stripped / 'sample.dll'}", common, case)
    else:
        linker = () if target == "elf-x86_64-gcc" else ("-fuse-ld=lld",)
        run(
            *TARGETS[target],
            *linker,
            "-shared",
            "-nostdlib",
            "-Wl,--no-undefined,--build-id=sha1",
            f"-Wl,--version-script={exports}",
            "-o",
            debug / "sample.so",
            common,
            case,
        )
        run(
            "llvm-strip",
            "--strip-all",
            "-o",
            stripped / "sample.so",
            debug / "sample.so",
        )


def build(output: Path) -> None:
    exports = Path("exports.map").resolve()
    exports.write_text("{ global: patchlens_case; local: *; };\n", encoding="ascii")
    sources = sorted((SOURCE / "cases").glob("*.c"))
    if not sources:
        raise ValueError("No synthetic case sources were found")

    for target in TARGETS:
        common = Path("common.o")
        compile_object(target, SOURCE / "common.c", common)
        for source in sources:
            for side in ("old", "new"):
                case = Path("case.o")
                compile_object(target, source, case, new=side == "new")
                link_pair(
                    target, common, case, output / source.stem / target / side, exports
                )

    artifacts = []
    for artifact in sorted(path for path in output.rglob("*") if path.is_file()):
        relative = artifact.relative_to(output)
        case_id, target, side, symbols, _ = relative.parts
        artifacts.append(
            {
                "case_id": case_id,
                "target": target,
                "side": side,
                "symbols": symbols,
                "path": relative.as_posix(),
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            }
        )
    (output / "manifest.json").write_text(
        json.dumps({"schema_version": 1, "artifacts": artifacts}, indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    build(Path(sys.argv[1]))
