"""Start the IDS service as a single unprivileged loopback worker."""

import argparse
import os

import uvicorn

from .api import create_app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="sentinel.sqlite3")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    ui_port = int(os.environ.get("SENTINEL_UI_PORT", "5173"))
    app = create_app(args.database, excluded_capture_ports=(args.port, ui_port))
    uvicorn.run(app, host="127.0.0.1", port=args.port, workers=1)


if __name__ == "__main__":
    main()
