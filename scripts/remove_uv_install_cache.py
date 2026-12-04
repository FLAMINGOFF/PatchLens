"""Remove installer cache records that contain source timestamps."""

import csv
import sysconfig
from pathlib import Path


def remove_install_cache(site_packages: Path) -> None:
    """Remove uv cache sidecars and their exact wheel RECORD entries."""
    for cache in sorted(site_packages.glob("*.dist-info/uv_cache.json")):
        record = cache.with_name("RECORD")
        relative = cache.relative_to(site_packages).as_posix()
        with record.open(encoding="utf-8", newline="") as source:
            rows = list(csv.reader(source))
        kept = [row for row in rows if not row or row[0] != relative]
        if len(kept) != len(rows):
            with record.open("w", encoding="utf-8", newline="") as destination:
                csv.writer(destination, lineterminator="\n").writerows(kept)
        cache.unlink()


def main() -> None:
    paths = sysconfig.get_paths()
    for package_root in sorted({paths["purelib"], paths["platlib"]}):
        remove_install_cache(Path(package_root))


if __name__ == "__main__":
    main()
