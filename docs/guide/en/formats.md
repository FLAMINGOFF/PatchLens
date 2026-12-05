# File formats

## PLX analysis export

A `.plx` file is a SQLite database for one analyzed program. The `program` row identifies the input by SHA-256 and records its architecture, format, and image base. The structural tables contain functions, chunks, basic blocks, instructions, control-flow edges, calls, and references. Tags and intermediate-representation summaries retain additional analysis details. Pseudocode and syntax-tree rows are optional. [PLX v1 SQL schema](../../../schemas/plx-v1.sql)

An RVA is relative to that side's image base. Add the base to obtain the corresponding virtual address. Chunk and block `end_rva` values are exclusive. A program's function and block IDs belong to its own PLX file.

You can give `patchlens analyze` an existing PLX to validate it. Passing two PLX exports to `patchlens diff` compares their saved structure directly. When PatchLens analyzes a binary, the default export cache stores its PLX under `plx/<first two SHA-256 digits>/<sha256>.plx` within the cache directory. The companion JSON records the backend, its version, and analysis options used for reuse. [Analyze result schema](../../../schemas/analyze-v1.schema.json)

## PLDB comparison session

A `.pldb` file is a SQLite comparison session. The `pair` and `side` tables record compared inputs and their original SHA-256 values. A directory session can contain multiple file pairs. Each `function_match.id` identifies a comparison relationship within the session. Its `old_fid` and `new_fid` refer to functions in their respective PLX exports. A relationship can have only one endpoint. [PLDB v1 SQL schema](../../../schemas/pldb-v1.sql)

The session stores block matches, structural edits, and available pseudocode in its function views. Rankings and rule evidence are stored in `finding` and `rule_hit`. Review notes and verdicts live in `annotation`. The `function_view.view_zst` column holds Zstandard-compressed JSON, with the inner schema identifier `patchlens.function_view/v1`. The payload schema also describes JSON fields such as side metadata and match evidence. [PLDB v1 JSON schema](../../../schemas/pldb-v1.schema.json)

Both databases use SQLite `PRAGMA user_version = 1`, and PatchLens rejects unrecognized versions. Use the file type appropriate for the command, and check the schema before reading database columns directly. When working in Python, `patchlens.open(path)` opens a PLDB session. [Python API](../../../python/patchlens/__init__.py)

## Reports

Run `patchlens triage` to save the ranking before exporting. Reports use the saved results. Continue from the [first comparison](./tutorial.md) to try these exports with its synthetic session.

```sh
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f html -o "$work/report.html"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f json -o "$work/report.json"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f md -o "$work/report.md"
uv run --locked --no-sync patchlens report "$work/comparison.pldb" -f sarif -o "$work/report.sarif"
```

| `-f` value | Output | Contents |
| --- | --- | --- |
| `html` (default) | `.html` | Self-contained local report with rankings, structural differences, annotations, and pseudocode when available. |
| `json` | `.json` | UTF-8 `patchlens.triage/v1` data with the ranked candidates, scores, evidence, block counts, and session summary. Saved annotations and a single associated advisory are included when available. [JSON schema](../../../schemas/triage-v1.schema.json) |
| `md` or `markdown` | `.md` | Markdown with the summary, ranking, evidence, structural differences, and available pseudocode. |
| `sarif` | `.sarif` | SARIF 2.1.0 for one compared file pair, with candidate locations and scores. [SARIF validation schema](../../../testdata/fixtures/sarif/sarif-schema-2.1.0.json) |
| `bindiff` | `.BinDiff` | BinDiff 8 SQLite results for one compared file pair, containing one-to-one matches. Requires the two matching PLX files in the configured cache. BinDiff reads the corresponding `.BinExport` files alongside the result. [Export implementation](../../../python/patchlens/reports/_bindiff.py) |

HTML and Markdown can fill missing pseudocode from matching local analysis projects when available. The report still includes saved structural differences if those projects or pseudocode are unavailable.

Use `-f json` to select a JSON report file. Use `--json` to print the command result on standard output as `patchlens.report/v1`, with the path and format of the file written. Consumers of that output can use its separate schema. [Report command result schema](../../../schemas/report-v1.schema.json)

Other structured CLI results have their own schema identifiers, including the results of `diff` and `diff-tree`. Use each payload's `schema` field when deciding how to read it. [Diff result schema](../../../schemas/diff-v1.schema.json) · [Directory comparison result schema](../../../schemas/diff-tree-v1.schema.json)
