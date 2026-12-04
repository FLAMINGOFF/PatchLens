"""Run the synthetic sample toolchain and publish its generated files."""

import argparse
import subprocess
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parents[1] / "testdata" / "synth"


def build(output: Path, *, no_cache: bool) -> None:
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix=".patchlens-synth-") as directory:
        staging = Path(directory)
        image_id = staging / "image-id"
        options = ["--no-cache"] if no_cache else []
        subprocess.run(
            [
                "docker",
                "build",
                "--platform",
                "linux/amd64",
                *options,
                "--iidfile",
                image_id,
                SOURCE,
            ],
            check=True,
        )

        archive = staging / "artifacts.tar"
        with archive.open("wb") as stream:
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/amd64",
                    "--network",
                    "none",
                    image_id.read_text(encoding="ascii").strip(),
                ],
                stdout=stream,
                check=True,
            )
        result = staging / "result"
        with tarfile.open(archive) as contents:
            contents.extractall(result, filter="data")

        if not output.exists():
            result.replace(output)
            return

        manifest = output / "manifest.json"
        manifest.unlink(missing_ok=True)
        for artifact in sorted(path for path in result.rglob("*") if path.is_file()):
            relative = artifact.relative_to(result)
            if relative == Path("manifest.json"):
                continue
            destination = output / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            artifact.replace(destination)
        (result / "manifest.json").replace(manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", type=Path, default=SOURCE / "out", help="Output directory"
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Rebuild the Docker image without cached layers",
    )
    options = parser.parse_args()
    build(options.out, no_cache=options.no_cache)


if __name__ == "__main__":
    main()
