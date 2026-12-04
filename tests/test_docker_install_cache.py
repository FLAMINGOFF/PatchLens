import csv
from pathlib import Path

from scripts.remove_uv_install_cache import remove_install_cache


def test_remove_install_cache_preserves_other_record_entries(tmp_path: Path) -> None:
    package = tmp_path / "synthetic.dist-info"
    package.mkdir()
    cache = package / "uv_cache.json"
    cache.write_text('{"timestamp": {"secs_since_epoch": 7}}', encoding="utf-8")
    record = package / "RECORD"
    runtime_rows = [
        ["synthetic.py", "sha256=original", "7"],
        ["package,with,commas/uv_cache.json", "sha256=other", "6"],
        ["synthetic.dist-info/METADATA", "sha256=metadata", "8"],
        ["synthetic.dist-info/RECORD", "", ""],
    ]
    with record.open("w", encoding="utf-8", newline="") as output:
        csv.writer(output).writerows(
            [*runtime_rows, ["synthetic.dist-info/uv_cache.json", "sha256=cache", "41"]]
        )

    remove_install_cache(tmp_path)

    assert not cache.exists()
    with record.open(encoding="utf-8", newline="") as source:
        assert list(csv.reader(source)) == runtime_rows
    contents = record.read_bytes()
    remove_install_cache(tmp_path)
    assert record.read_bytes() == contents
