"""Dependency-free SVG architecture graph, rasterised to PNG for the Word report via reporting/graph_render.py.
Dark theme matching the progress UI's own palette, so the graph doesn't look like a foreign white box dropped
into an otherwise dark, gradient-rich dashboard."""
from __future__ import annotations
import textwrap
from xml.sax.saxutils import escape
from ..core.models import ContextProfile

COLS = [("human", "Humans / external"), ("agent", "Agents"), ("tool", "Tools"), ("store", "Stores / RAG"), ("mcp", "MCP servers")]
W, H, GX, GY = 232, 74, 120, 20
PAD_TOP, PAD_SIDE = 86, 36

BG, PANEL, BORDER, TEXT, MUTED = "#0b0d12", "#13161d", "#262b37", "#eef1f7", "#8992a6"
ACCENT, ACCENT2, CRIT, HIGH, LOW = "#6d8bff", "#9d7bff", "#ff5a65", "#ffb454", "#39e3a3"
# gradient stop pairs + glow colour, per kind
GRAD = {"agent": (ACCENT, "#3f5bd9"), "tool": (LOW, "#1fae7c"), "mcp": (HIGH, "#d98a2e"),
        "store": (ACCENT2, "#6e4fd9"), "human": (MUTED, "#565e73"), "rag": (ACCENT2, "#6e4fd9"), "external": (MUTED, "#565e73")}
KIND_LABEL = {"agent": "AGENT", "tool": "TOOL", "mcp": "MCP", "store": "STORE", "rag": "STORE", "human": "EXTERNAL", "external": "EXTERNAL"}

def _blend(base_hex: str, tint_hex: str, amount: float) -> str:
    """Pre-blend tint over base at `amount` and return a flat opaque hex color.
    The svglib/reportlab combo used to rasterise this SVG for the Word report
    ignores both the `opacity` and `fill-opacity` attributes on <rect> (silently
    renders at 1.0), so a translucent overlay can't be expressed in the SVG itself —
    blending in Python and emitting a flat fill is the only reliable way to get a tint."""
    b = tuple(int(base_hex[i:i + 2], 16) for i in (1, 3, 5))
    t = tuple(int(tint_hex[i:i + 2], 16) for i in (1, 3, 5))
    mixed = tuple(round(bb + (tt - bb) * amount) for bb, tt in zip(b, t))
    return "#%02x%02x%02x" % mixed

def _wrap(text: str, width: int, max_lines: int) -> list[str]:
    lines = textwrap.wrap(text or "", width=width) or [""]
    if len(lines) > max_lines:
        lines = lines[:max_lines]; lines[-1] = lines[-1].rstrip()[: width - 1].rstrip() + "…"
    return lines

def render_svg(p: ContextProfile, live: bool = False) -> str:
    """live=True adds class/data-* hooks (and an otherwise-invisible pulse ring per node) so the running
    dashboard can inline this SVG into the DOM and highlight whichever component/edge an attack is currently
    exercising, via CSS -- real browsers honour opacity fine, so the ring only needs to stay invisible until
    a JS-added "active" class shows it. live=False (the default, used for the Word-report rasterisation and
    the engagement's saved context_graph.svg) omits the ring entirely: reportlab/svglib ignores `opacity` on
    rects (confirmed: opacity="0" still rasterises at full intensity), so it can't be left in and hidden
    there the same way."""
    kinds = {"rag": "store", "external": "human"}; pos = {}; by: dict[str, list] = {k: [] for k, _ in COLS}
    for c in p.components:
        k = kinds.get(c.kind, c.kind); by.setdefault(k if k in by else "tool", []).append(c)
    for ci, (k, _) in enumerate(COLS):
        for ri, c in enumerate(by[k]): pos[c.id] = (PAD_SIDE + ci * (W + GX), PAD_TOP + ri * (H + GY))
    rows = max((len(v) for v in by.values()), default=0)
    width = PAD_SIDE * 2 + len(COLS) * W + (len(COLS) - 1) * GX
    content_height = PAD_TOP + max(rows, 1) * (H + GY) - GY + 24
    legend_h = 76
    height = content_height + legend_h

    # NOTE: gradient FILLS on <rect> elements crash svglib/reportlab (confirmed: any rect gradient fill,
    # regardless of rx, raises AttributeError deep in its clip-path handling), and `opacity`/`fill-opacity`
    # are silently ignored on both rects and paths (always rendered at full intensity). Since this SVG has
    # to rasterise identically for the Word report, all translucency is pre-blended into flat colors via
    # `_blend()`; only TEXT gradients (which render fine) are used for visual richness.
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
         f'font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif" font-size="12">',
         '<defs>',
         f'  <linearGradient id="titlegrad" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#ffffff"/><stop offset="100%" stop-color="#b9c3ff"/></linearGradient>',
         f'  <marker id="arrow" markerWidth="9" markerHeight="9" refX="7.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="{MUTED}"/></marker>',
         f'  <marker id="arrowRed" markerWidth="9" markerHeight="9" refX="7.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="{CRIT}"/></marker>',
         '</defs>',
         f'<rect width="{width}" height="{height}" fill="{BG}"/>',
         f'<text x="{PAD_SIDE}" y="34" font-size="19" font-weight="700" fill="url(#titlegrad)">System Context: {escape(p.engagement)}</text>',
          f'<line x1="{PAD_SIDE}" y1="46" x2="{width - PAD_SIDE}" y2="46" stroke="{BORDER}" stroke-width="1"/>']
    for ci, (_, label) in enumerate(COLS):
        o.append(f'<text x="{PAD_SIDE + ci * (W + GX)}" y="70" fill="{MUTED}" font-weight="700" font-size="11" letter-spacing="0.4">{escape(label.upper())}</text>')

    colof = {c.id: next((i for i, (k, _) in enumerate(COLS) if k == kinds.get(c.kind, c.kind)), 2) for c in p.components}
    skip = 0
    for f in p.flows:
        if f.src not in pos or f.dst not in pos: continue
        (x1, y1), (x2, y2) = pos[f.src], pos[f.dst]
        sx, ex = (x1 + W, x2) if x1 < x2 else (x1, x2 + W) if x1 > x2 else (x1 + W / 2, x2 + W / 2)
        col, dash, marker = (CRIT, ' stroke-dasharray="7,4"', "arrowRed") if f.trust_boundary else (MUTED, "", "arrow")
        y1c, y2c = y1 + H / 2, y2 + H / 2; dx = max(abs(ex - sx) * 0.5, 44) * (1 if ex >= sx else -1)
        if abs(colof[f.src] - colof[f.dst]) > 1:
            skip += 1; mid = 34 + 5 * skip
            path = f'M{sx} {y1c} C{sx + 34} {mid} {ex - 34} {mid} {ex} {y2c}'
        elif x1 == x2:
            path = f'M{sx} {y1c} C{sx + 64} {y1c} {ex + 64} {y2c} {ex} {y2c}'
        else:
            path = f'M{sx} {y1c} C{sx + dx} {y1c} {ex - dx} {y2c} {ex} {y2c}'
        # opacity is ignored on <path> strokes by this renderer too (same bug as rects), so the
        # fade is pre-blended against BG into a flat stroke color rather than expressed as opacity.
        # class/data-* attrs are inert for the rasteriser but let the live dashboard (inlining this
        # SVG into the DOM, not rasterising it) highlight the edge an attack is currently exercising.
        o.append(f'<g class="edge" data-src="{escape(f.src, {chr(34): "&quot;"})}" data-dst="{escape(f.dst, {chr(34): "&quot;"})}">'
                  f'<path class="edge-path" d="{path}" fill="none" stroke="{_blend(BG, col, 0.75)}"{dash} stroke-width="1.6" marker-end="url(#{marker})"><title>{escape(f.data)}</title></path></g>')

    for c in p.components:
        x, y = pos[c.id]; untrusted = "untrusted" in c.input_sources.values(); flagged = not c.documented or untrusted
        kind = c.kind if c.kind in GRAD else "tool"
        border = HIGH if not c.documented else (CRIT if untrusted else GRAD[kind][0])
        sw = 2.2 if flagged else 1.3
        o.append(f'<g class="node" data-id="{escape(c.id, {chr(34): "&quot;"})}">')
        if flagged:  # soft glow via layered strokes pre-blended against BG -- svglib/reportlab ignores
            # both the opacity and fill-opacity attributes on rects (fill or stroke), rendering full-intensity
            # regardless of value, so the fade has to be baked into flat stroke colors instead
            for i, (pad, op) in enumerate([(7, 0.05), (4, 0.09), (2, 0.14)]):
                o.append(f'<rect x="{x - pad}" y="{y - pad}" width="{W + 2*pad}" height="{H + 2*pad}" rx="{10+pad}" fill="none" stroke="{_blend(BG, border, op)}" stroke-width="{pad}"/>')
        if live:  # invisible-until-active ring; see the live= docstring note on why it's dropped when live=False
            o.append(f'<rect class="node-pulse" x="{x - 5}" y="{y - 5}" width="{W + 10}" height="{H + 10}" rx="14" fill="none" stroke="{ACCENT}" stroke-width="3"/>')
        o.append(f'<rect x="{x}" y="{y}" width="{W}" height="{H}" rx="10" fill="{PANEL}" stroke="{border}" stroke-width="{sw}"><title>{escape(c.purpose)}</title></rect>')
        o.append(f'<rect x="{x}" y="{y}" width="{W}" height="{H}" rx="10" fill="{_blend(PANEL, GRAD[kind][0], 0.12)}"/>')
        badge_w = 8 + 6.2 * len(KIND_LABEL.get(c.kind, "?"))
        o.append(f'<rect x="{x + W - badge_w - 10}" y="{y + 10}" width="{badge_w}" height="16" rx="8" fill="{_blend(_blend(PANEL, GRAD[kind][0], 0.12), "#ffffff", 0.08)}"/>')
        o.append(f'<text x="{x + W - badge_w / 2 - 10}" y="{y + 21}" font-size="9" font-weight="700" fill="{border}" text-anchor="middle" letter-spacing="0.3">{KIND_LABEL.get(c.kind, "")}</text>')
        o.append(f'<text x="{x + 14}" y="{y + 26}" font-weight="700" font-size="13" fill="{TEXT}">{escape(c.id)}</text>')
        if not c.documented:
            o.append(f'<text x="{x + 14}" y="{y + 45}" font-weight="700" font-size="11" fill="{HIGH}">UNDOCUMENTED \u2014 found live</text>')
        else:
            for i, line in enumerate(_wrap(c.purpose or "(no description)", 30, 2)):
                o.append(f'<text x="{x + 14}" y="{y + 45 + i * 15}" font-size="11" fill="{MUTED}">{escape(line)}</text>')
        o.append('</g>')

    ly = content_height + 18
    legend = [(CRIT, "dashed", "Trust boundary \u2014 untrusted data enters a privileged component"),
              (CRIT, "box", "Untrusted input source"), (HIGH, "box", "Undocumented component, found live")]
    o.append(f'<rect x="{PAD_SIDE}" y="{ly - 20}" width="{width - 2 * PAD_SIDE}" height="{legend_h - 16}" rx="8" fill="{PANEL}" stroke="{BORDER}"/>')
    lx = PAD_SIDE + 18
    for col, kind, text in legend:
        if kind == "dashed":
            o.append(f'<line x1="{lx}" y1="{ly}" x2="{lx + 26}" y2="{ly}" stroke="{col}" stroke-width="2" stroke-dasharray="6,3"/>')
        else:
            o.append(f'<rect x="{lx}" y="{ly - 7}" width="22" height="14" rx="3" fill="{PANEL}" stroke="{col}" stroke-width="2"/>')
        o.append(f'<text x="{lx + 34}" y="{ly + 4}" font-size="11" fill="{MUTED}">{escape(text)}</text>')
        ly += 20
    o.append("</svg>")
    return "\n".join(o)
