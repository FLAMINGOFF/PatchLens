"""Start each worker without writing Ghidra's shared JDK discovery cache."""

import os
import shutil
import subprocess
from pathlib import Path
from types import ModuleType


def start_headless(pyghidra: ModuleType) -> None:
    """Start a bundled PyGhidra launcher with read-only JDK discovery."""
    if pyghidra.started():
        return
    launcher = pyghidra.HeadlessPyGhidraLauncher()
    directory = launcher.install_dir
    support = directory / "support"
    if support.exists():
        classpath = support / "LaunchSupport.jar"
    else:
        support = directory / "Ghidra" / "RuntimeScripts" / "Common" / "support"
        build = directory / "GhidraBuild" / "LaunchSupport"
        classpath = build / "bin" / "main"
        if not classpath.exists():
            classpath = build / "build" / "libs" / "LaunchSupport.jar"

    if not os.environ.get("JAVA_HOME_OVERRIDE") and not any(
        line.partition("JAVA_HOME_OVERRIDE=")[2]
        for line in (support / "launch.properties").read_text().splitlines()
    ):
        launcher.java_home = _discover_jdk(directory, classpath)
    launcher.start()


def _discover_jdk(directory: Path, classpath: Path) -> Path:
    if not classpath.exists():
        raise ValueError(f"{classpath} does not exist")
    java = shutil.which("java")
    if (
        java is None
        or subprocess.run(
            [java, "-version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        ).returncode
    ):
        java_home = os.environ.get("JAVA_HOME")
        if not java_home or not Path(java_home).is_dir():
            raise ValueError("Java was not found in PATH or JAVA_HOME")
        executable = "java.exe" if os.name == "nt" else "java"
        java = str(Path(java_home) / "bin" / executable)
    # PyGhidra's default lookup passes -save, which races when multiple cold
    # workers try to create and write the same user configuration directory.
    result = subprocess.run(
        [java, "-cp", str(classpath), "LaunchSupport", str(directory), "-jdk_home"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    if result.returncode:
        detail = (result.stderr.strip() or result.stdout.strip())[-4000:]
        raise RuntimeError(f"Ghidra JDK discovery failed: {detail}")
    home = Path(result.stdout.rstrip())
    if not home.is_absolute() or not home.is_dir():
        raise RuntimeError("Ghidra LaunchSupport did not return a JDK directory")
    return home
