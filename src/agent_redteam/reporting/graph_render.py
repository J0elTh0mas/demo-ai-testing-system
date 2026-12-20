"""Rasterises the recon context graph (SVG) to PNG for embedding in the Word report. Best-effort: if the
rasteriser isn't installed/working in this environment, callers fall back to a text pointer instead."""
from __future__ import annotations
import io
from pathlib import Path

def svg_to_png_bytes(svg_path: str | Path, scale: float = 2.0) -> bytes | None:
    try:
        from svglib.svglib import svg2rlg
        from reportlab.graphics import renderPM
    except ImportError:
        return None
    try:
        drawing = svg2rlg(str(svg_path))
        if drawing is None: return None
        drawing.width *= scale; drawing.height *= scale; drawing.scale(scale, scale)
        buf = io.BytesIO(); renderPM.drawToFile(drawing, buf, fmt="PNG", dpi=150); buf.seek(0)
        return buf.read()
    except Exception:
        return None
