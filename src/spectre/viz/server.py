"""Static file server for the 3D dashboard.

Serves the bundled `index.html` next to the exported `spectre-data.json` from a single
directory, so the dashboard needs no build step and no network access beyond the Three.js
module it loads in the browser.
"""

from __future__ import annotations

import shutil
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ASSET_DIR = Path(__file__).resolve().parent


class _QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def end_headers(self) -> None:
        # The export is regenerated on every `spectre viz`; never let a browser cache it.
        self.send_header("Cache-Control", "no-store, must-revalidate")
        super().end_headers()


def prepare(serve_dir: Path, data_path: Path) -> Path:
    serve_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ASSET_DIR / "index.html", serve_dir / "index.html")
    # The page loads three.js from vendor/ rather than a CDN, so it works offline.
    vendor_dst = serve_dir / "vendor"
    vendor_dst.mkdir(exist_ok=True)
    for name in ("three.min.js", "OrbitControls.js"):
        src = ASSET_DIR / "vendor" / name
        if src.exists():
            shutil.copyfile(src, vendor_dst / name)
    dst = serve_dir / "spectre-data.json"
    # The exporter writes straight into the serve directory, so the payload is often
    # already in place; copying it onto itself is an error, not a no-op.
    if data_path.resolve() != dst.resolve():
        shutil.copyfile(data_path, dst)
    return serve_dir / "index.html"


def serve(serve_dir: Path, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    handler = partial(_QuietHandler, directory=str(serve_dir))
    httpd = ThreadingHTTPServer((host, port), handler)
    return httpd


def serve_blocking(serve_dir: Path, host: str = "127.0.0.1", port: int = 8765) -> None:
    httpd = serve(serve_dir, host, port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def serve_background(serve_dir: Path, host: str = "127.0.0.1", port: int = 8765):
    httpd = serve(serve_dir, host, port)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, t
