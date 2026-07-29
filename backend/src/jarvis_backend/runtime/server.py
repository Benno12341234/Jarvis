"""HTTPS-only backend runtime supervised by the WinUI parent process."""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
import sys
from collections.abc import Callable
from io import BufferedIOBase
from typing import cast

import uvicorn

from jarvis_backend.main import create_app
from jarvis_backend.runtime.bootstrap import encode_readiness, read_bootstrap
from jarvis_backend.runtime.contracts import (
    BackendBootstrap,
    BackendReadiness,
    BootstrapValidationError,
)
from jarvis_backend.runtime.parent import is_process_alive


class DesktopSupervisedServer(uvicorn.Server):
    """Uvicorn server that reports readiness only after HTTPS startup succeeds."""

    def __init__(
        self,
        config: uvicorn.Config,
        readiness_callback: Callable[[], None],
    ) -> None:
        super().__init__(config)
        self._readiness_callback = readiness_callback

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if not self.should_exit:
            self._readiness_callback()


def _configure_server(
    bootstrap: BackendBootstrap,
) -> tuple[DesktopSupervisedServer, socket.socket]:
    app = create_app(session_token=bootstrap.session_token)
    config = uvicorn.Config(
        app,
        host=bootstrap.host,
        port=bootstrap.port,
        access_log=False,
        log_config=None,
        server_header=False,
        ssl_certfile=bootstrap.certificate_path,
        ssl_keyfile=bootstrap.private_key_path,
        ssl_keyfile_password=bootstrap.private_key_password,
    )
    config.load()
    if not isinstance(config.ssl, ssl.SSLContext):
        raise BootstrapValidationError("JARVIS-RUNTIME-TLS-NOT-CONFIGURED")
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    listener = config.bind_socket()
    selected_port = listener.getsockname()[1]
    if not 49152 <= selected_port <= 65535:
        listener.close()
        raise BootstrapValidationError("JARVIS-RUNTIME-PORT-OUTSIDE-DYNAMIC-RANGE")

    def report_readiness() -> None:
        message = encode_readiness(BackendReadiness(process_id=os.getpid(), port=selected_port))
        sys.stdout.buffer.write(message)
        sys.stdout.buffer.flush()

    server = DesktopSupervisedServer(config, report_readiness)
    app.state.request_runtime_shutdown = lambda: setattr(server, "should_exit", True)
    return server, listener


async def _watch_parent(server: DesktopSupervisedServer, process_id: int) -> None:
    while not server.should_exit:
        await asyncio.sleep(1)
        if not is_process_alive(process_id):
            server.should_exit = True
            return


async def serve(bootstrap: BackendBootstrap) -> None:
    """Run one backend listener for the lifetime of its verified parent."""

    bootstrap.validate_parent()
    server, listener = _configure_server(bootstrap)
    watcher = asyncio.create_task(_watch_parent(server, bootstrap.parent_process_id))
    try:
        await server.serve(sockets=[listener])
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        listener.close()


def main() -> int:
    """Process entry point. Failures expose only stable error identifiers."""

    try:
        bootstrap = read_bootstrap(cast(BufferedIOBase, sys.stdin.buffer))
        asyncio.run(serve(bootstrap))
    except BootstrapValidationError as error:
        sys.stderr.write(f"{error}\n")
        return 2
    except (OSError, RuntimeError, ValueError):
        sys.stderr.write("JARVIS-RUNTIME-STARTUP-FAILED\n")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
