"""Build a single self-contained HTML dashboard.

Inlines the vendored three.js build and the scan payload into one file, so the result can
be double-clicked, emailed, or archived and still works with no server and no network.
The page itself is the same `index.html` the local server uses - it reads inline data when
present and falls back to fetching, so there is only one implementation to maintain.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

VENDOR_DIR = Path(__file__).resolve().parent / "vendor"
INDEX_HTML = Path(__file__).resolve().parent / "index.html"

VENDOR_FILES = ("three.min.js", "OrbitControls.js")

# `</script>` inside an inline JSON or JS payload would terminate the tag early. This is
# the standard escape and is invisible to the JSON parser and the JS engine.
_SAFE_CLOSE = re.compile(r"</script", re.I)


def _escape_for_inline(text: str) -> str:
    return _SAFE_CLOSE.sub(r"<\\/script", text)


def build_standalone(data: dict, out_path: Path) -> Path:
    """Write a single-file dashboard containing the library, the page, and the data."""
    html = INDEX_HTML.read_text(encoding="utf-8")

    missing = [f for f in VENDOR_FILES if not (VENDOR_DIR / f).exists()]
    if missing:
        raise FileNotFoundError(
            f"vendored assets missing from {VENDOR_DIR}: {missing}. "
            "They are committed to the repository; restore them to build a standalone file."
        )

    # Replace the two vendor <script src> tags with their contents, inlined.
    for name in VENDOR_FILES:
        src = (VENDOR_DIR / name).read_text(encoding="utf-8")
        tag = f'<script src="vendor/{name}"></script>'
        if tag not in html:
            raise ValueError(f"index.html no longer references vendor/{name}; "
                             "the standalone builder needs updating")
        html = html.replace(tag, f"<script>\n{_escape_for_inline(src)}\n</script>", 1)

    payload = json.dumps(data, separators=(",", ":"))
    block = (
        f'<script type="application/json" id="spectre-data">'
        f"{_escape_for_inline(payload)}</script>"
    )
    # Insert immediately before the dashboard script so the data exists when it runs.
    marker = "<script>\nconst OrbitControls"
    if marker not in html:
        raise ValueError("index.html dashboard script marker not found; "
                         "the standalone builder needs updating")
    html = html.replace(marker, f"{block}\n{marker}", 1)

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    return out_path


def standalone_size_note(path: Path) -> str:
    kb = path.stat().st_size / 1024
    return f"{kb:,.0f} KB"
