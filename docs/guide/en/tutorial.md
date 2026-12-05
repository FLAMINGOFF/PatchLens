# First comparison

This example changes the return value of the synthetic function `sample_value` from 4 to 5. The generator writes two local PLX files with the saved instructions and blocks. Use a Bash shell at the repository root after [installation](./installation.md).

## Generate and compare

```bash
work="$(mktemp -d)"
uv run --locked --no-sync python testdata/synth/gallery.py constant-update --out "$work"
uv run --locked --no-sync patchlens diff \
  "$work/old.plx" "$work/new.plx" -o "$work/comparison.pldb"
```

The comparison pairs one function and marks it changed. The `.pldb` session stores its match and the saved structural differences.

## Rank changes and write a report

```bash
uv run --locked --no-sync patchlens triage "$work/comparison.pldb" --top 5
uv run --locked --no-sync patchlens report \
  "$work/comparison.pldb" -f html -o "$work/report.html"
```

Triage saves the ranking in the session. Expect one candidate named `sample_value` and an empty rule column. Open `$work/report.html` locally to see the changed immediate in its `mov` instruction. For a structured report, use `-f json -o "$work/report.json"`.

## Inspect the session in your browser

Build the interface once, then start the workbench on an available loopback port.

```bash
just build-web
uv run --locked --no-sync patchlens serve "$work/comparison.pldb" --port 0
```

Open the printed `127.0.0.1` address and enter the access token from the terminal. Select the candidate and inspect the changed instruction in the two sides of the comparison. Press Ctrl+C in the terminal to stop the server.

Repeat the comparison with another generated case to see a different type of change. [Gallery](../../../site/gallery/en.md)
