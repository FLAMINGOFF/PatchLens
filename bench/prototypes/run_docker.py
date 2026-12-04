"""Run the backend prototype against generated PatchLens synthetic artifacts."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parent


def run_comparison(artifacts: Path) -> bytes:
    artifacts = artifacts.resolve(strict=True)
    if not (artifacts / "manifest.json").is_file():
        raise ValueError(f"Missing synthetic manifest in {artifacts}")

    with TemporaryDirectory() as directory:
        image_id = Path(directory) / "image-id"
        build = [
            "docker",
            "build",
            "--platform",
            "linux/amd64",
            "--iidfile",
            str(image_id),
        ]
        if proxy_ca := os.environ.get("CODEX_PROXY_CERT"):
            build.extend(["--secret", f"id=patchlens_ca,src={proxy_ca}"])
        subprocess.run([*build, str(SOURCE)], check=True, stdout=sys.stderr)

        return subprocess.check_output(
            [
                "docker",
                "run",
                "--rm",
                "--platform",
                "linux/amd64",
                "--network",
                "none",
                "--mount",
                f"type=bind,source={artifacts},target=/artifacts,readonly",
                image_id.read_text(encoding="ascii").strip(),
            ]
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path, help="Output directory from just synth")
    parser.add_argument("--output", type=Path, help="Write the report to a JSON file")
    options = parser.parse_args()
    report = run_comparison(options.artifacts)
    json.loads(report)
    if options.output is None:
        sys.stdout.buffer.write(report)
    else:
        options.output.parent.mkdir(parents=True, exist_ok=True)
        options.output.write_bytes(report)


if __name__ == "__main__":
    main()
