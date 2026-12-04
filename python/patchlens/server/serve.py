"""Run the local API on a single IPv4 loopback socket."""

import socket
from collections.abc import Callable
from pathlib import Path

import uvicorn

from patchlens.errors import PatchLensError
from patchlens.session import Session

_HOST = "127.0.0.1"


def run_server(
    session: Session | None,
    *,
    port: int,
    announce: Callable[[str, str], None],
    cache_dir: Path | None = None,
    install_dir: Path | None = None,
) -> None:
    """Bind before announcing the URL so port zero can pick a free port."""
    from patchlens.server import create_app

    app = create_app(session, cache_dir=cache_dir, install_dir=install_dir)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((_HOST, port))
        except OSError as error:
            raise PatchLensError(
                f"Could not bind the local API to {_HOST}:{port}: {error}", exit_code=4
            ) from error
        bound_port = int(listener.getsockname()[1])
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host=_HOST,
                port=bound_port,
                proxy_headers=False,
                access_log=False,
                workers=1,
                log_level="warning",
                ws="none",
            )
        )
        announce(f"http://{_HOST}:{bound_port}", app.state.access_token)
        try:
            server.run(sockets=[listener])
        except KeyboardInterrupt:
            if not server.started:
                raise
        if not server.started:
            raise PatchLensError("The local API failed to start", exit_code=10)
