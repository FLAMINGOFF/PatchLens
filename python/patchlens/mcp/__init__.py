"""Serve a PatchLens session to AI agents over the Model Context Protocol.

`patchlens mcp` runs the server on stdio. The tools read one diff session: the
ranked candidates, a function's structural and pseudocode differences, and the
evidence for explaining a candidate. Only `open_session` and first-use scoring
change what the server or the session holds, and only a server started with
`--llm` sends anything to a model.
"""

from patchlens.mcp._server import TOOLS, create_server, run_stdio

__all__ = ["TOOLS", "create_server", "run_stdio"]
