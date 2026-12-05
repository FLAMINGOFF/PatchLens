# Develop a disassembler plugin

An adapter connects an open disassembler window to the local PatchLens workbench. `patchlens serve` opens the session and supplies colors and cursor events. The shared client uses only the Python standard library and supports Python 3.9. For host setup and a synthetic comparison to work with, see [Installation](./installation.md) and the [Tutorial](./tutorial.md).

## Adapter responsibilities

| Component | Source | Responsibility |
| --- | --- | --- |
| Shared client | `plugins/common/patchlens_link.py` | Authenticated local requests, color ordering, cursor publishing and following |
| IDA Pro | `plugins/ida/patchlens/patchlens_ida.py` | Color functions, listing items and graph nodes. Hook screen address changes and dispatch jumps with `execute_sync`. |
| Binary Ninja | `plugins/binja/patchlens/__init__.py` | Set block highlights and candidate tags. Subscribe to UI address changes and navigate on the main thread. |
| Ghidra | `plugins/ghidra/PatchLens/ghidra_scripts/PatchLensFollow.py` | Color ranges and add candidate bookmarks. Commit the coloring transaction before following in the cancellable PyGhidra script. |

1. Use the opened binary's SHA-256 to request its session side. Keep the current image base from the host and convert between absolute addresses and RVAs with `address = image_base + rva`.
2. Apply `color_plan()` in order. Its ranges have exclusive ends, and block colors override function colors. A ranked function may carry the label `PatchLens #<rank>`.
3. Create a source ID for each connection with `new_source()`. Start following after the latest event. Publish host address changes with `Publisher.moved()`. Before applying a followed jump, call `Publisher.suppress()` to avoid echoing that address back. Move UI operations onto the host's UI or script thread.
4. Stop the publisher and follower when disconnecting, and unregister host callbacks when the host uses them.

## Workbench protocol

`Link` connects directly to the `http://127.0.0.1:<port>` address printed by the service. It sends the token in the bearer authorization header. Keep the token out of URLs and logs.

| Request | Result |
| --- | --- |
| `GET /api/link/sides` | Session input identities. The service uses the first matching side if a digest appears more than once. |
| `GET /api/link/coloring?sha256=<digest>` | Ranges for changed, added or removed functions and blocks. A digest absent from the session returns HTTP 404. |
| `POST /api/link/cursor` | A host sends `source`, `sha256`, and `rva`. The workbench sends a match ID and at least one side RVA. The response includes a sequence number and target addresses by digest. |
| `GET /api/link/cursor?after=<seq>&wait=<seconds>` | The latest event with a sequence greater than `after`, or HTTP 204 after the wait expires. The maximum wait is 30 seconds. |

The service maps unchanged blocks by offset and changed blocks by the paired block's start. When a block has no counterpart, the paired function entry is the fallback. The service keeps the latest cursor event in memory. Reconnect after a service restart to pick up the new token and sequence.

## Package and verify offline

From the checkout root with the development environment prepared, build the three ZIP archives and test their layout, reproducibility and shared client against a synthetic session.

```sh
uv run --offline --no-project --python 3.12 python scripts/package_plugins.py --out target/plugins
uv run --offline --locked --no-sync pytest tests/test_link.py tests/test_package_plugins.py
```

`just package-plugins` uses the same packager. Each archive includes the client and license. The package version comes from `pyproject.toml`. The Ghidra archive targets the release pinned in `scripts/ghidra-version.env`. Use the packager's `--ghidra-version` option for a specific installed release.

With the frontend dependencies and Playwright Chromium already present, exercise workbench cursor events against the loopback service.

```sh
just build-web
uv run --offline --locked --no-sync pytest -m "browser and not network" tests/test_web_link.py
```

For a host UI check, run `just synth` and create a separate session from the executable pair under `testdata/synth/out/feature-flag/elf-x86_64-gcc/{old,new}/debug/sample.so`. Open that session in the workbench and one of those same binaries in the disassembler. Check the highlights, follow a block selection in each direction, and disconnect. The automated checks cover the client, service and browser. The host UI checks run in each disassembler.
