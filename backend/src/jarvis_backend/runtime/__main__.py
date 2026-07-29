"""Allow the packaged backend runtime to be started as a Python module."""

from jarvis_backend.runtime.server import main

raise SystemExit(main())

