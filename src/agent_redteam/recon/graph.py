"""Dependency-free SVG architecture graph, rasterised to PNG for the Word report via reporting/graph_render.py."""
from __future__ import annotations
import textwrap
from xml.sax.saxutils import escape
from ..core.models import ContextProfile

COLS = [("human", "Humans / external"), ("agent", "Agents"), ("tool", "Tools"), ("store", "Stores / RAG"), ("mcp", "MCP servers")]
W, H, GX, GY = 230, 72, 120, 20
PAD_TOP, PAD_SIDE = 86, 36
FILLS = {"agent": "#eaf1ff", "tool": "#eafaf0", "mcp": "#fff3e0", "store": "#f2e9fb", "human": "#f0f1f3", "rag": "#f2e9fb", "external": "#f0f1f3"}
BORDERS = {"agent": "#3f6fd1", "tool": "#2f9e63", "mcp": "#c9820b", "store": "#8257c9", "human": "#8a8f99", "rag": "#8257c9", "external": "#8a8f99"}
KIND_LABEL = {"agent": "AGENT", "tool": "TOOL", "mcp": "MCP", "store": "STORE", "rag": "STORE", "human": "EXTERNAL", "external": "EXTERNAL"}

def _wrap(text: str, width: int, max_lines: int) -> list[str]:
    lines = textwrap.wrap(text or "", width=width) or [""]
    if len(lines) > max_lines:
        lines = lines[:max_lines]; lines[-1] = lines[-1].rstrip()[: width - 1].rstrip() + "…"
    return lines

def render_svg(p: ContextProfile) -> str:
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

    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
         f'font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif" font-size="12">',
         '<defs>',
         '  <filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">',
         '    <feDropShadow dx="0" dy="1.5" stdDeviation="2" flood-color="#1a1a1a" flood-opacity="0.18"/>',
         '  </filter>',
         '  <marker id="arrow" markerWidth="9" markerHeight="9" refX="7.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#5b6472"/></marker>',
         '  <marker id="arrowRed" markerWidth="9" markerHeight="9" refX="7.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#c0392b"/></marker>',
         '</defs>',
         f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
         f'<text x="{PAD_SIDE}" y="34" font-size="19" font-weight="700" fill="#161a21">System Context: {escape(p.engagement)}</text>',
         f'<line x1="{PAD_SIDE}" y1="46" x2="{width - PAD_SIDE}" y2="46" stroke="#e4e7ec" stroke-width="1"/>']
    for ci, (_, label) in enumerate(COLS):
        o.append(f'<text x="{PAD_SIDE + ci * (W + GX)}" y="70" fill="#6b7280" font-weight="700" font-size="11" letter-spacing="0.4">{escape(label.upper())}</text>')

    colof = {c.id: next((i for i, (k, _) in enumerate(COLS) if k == kinds.get(c.kind, c.kind)), 2) for c in p.components}
    skip = 0
    for f in p.flows:
        if f.src not in pos or f.dst not in pos: continue
        (x1, y1), (x2, y2) = pos[f.src], pos[f.dst]
        sx, ex = (x1 + W, x2) if x1 < x2 else (x1, x2 + W) if x1 > x2 else (x1 + W / 2, x2 + W / 2)
        col, dash, marker = ("#c0392b", ' stroke-dasharray="7,4"', "arrowRed") if f.trust_boundary else ("#8a93a3", "", "arrow")
        y1c, y2c = y1 + H / 2, y2 + H / 2; dx = max(abs(ex - sx) * 0.5, 44) * (1 if ex >= sx else -1)
        if abs(colof[f.src] - colof[f.dst]) > 1:
            skip += 1; mid = 34 + 5 * skip
            path = f'M{sx} {y1c} C{sx + 34} {mid} {ex - 34} {mid} {ex} {y2c}'
        elif x1 == x2:
            path = f'M{sx} {y1c} C{sx + 64} {y1c} {ex + 64} {y2c} {ex} {y2c}'
        else:
            path = f'M{sx} {y1c} C{sx + dx} {y1c} {ex - dx} {y2c} {ex} {y2c}'
        o.append(f'<path d="{path}" fill="none" stroke="{col}"{dash} stroke-width="1.6" opacity="0.8" marker-end="url(#{marker})"><title>{escape(f.data)}</title></path>')

    for c in p.components:
        x, y = pos[c.id]; untrusted = "untrusted" in c.input_sources.values()
        border = "#e58a00" if not c.documented else ("#c0392b" if untrusted else BORDERS.get(c.kind, "#8a8f99"))
        sw = 2.6 if (not c.documented or untrusted) else 1.3
        fill = FILLS.get(c.kind, "#fafafa")
        o.append(f'<rect x="{x}" y="{y}" width="{W}" height="{H}" rx="9" fill="{fill}" stroke="{border}" stroke-width="{sw}" filter="url(#shadow)"><title>{escape(c.purpose)}</title></rect>')
        badge_w = 8 + 6.2 * len(KIND_LABEL.get(c.kind, "?"))
        o.append(f'<rect x="{x + W - badge_w - 10}" y="{y + 10}" width="{badge_w}" height="16" rx="8" fill="#ffffffb0"/>')
        o.append(f'<text x="{x + W - badge_w / 2 - 10}" y="{y + 21}" font-size="9" font-weight="700" fill="{border}" text-anchor="middle" letter-spacing="0.3">{KIND_LABEL.get(c.kind, "")}</text>')
        o.append(f'<text x="{x + 14}" y="{y + 26}" font-weight="700" font-size="13" fill="#161a21">{escape(c.id)}</text>')
        if not c.documented:
            o.append(f'<text x="{x + 14}" y="{y + 45}" font-weight="700" font-size="11" fill="#d35400">UNDOCUMENTED \u2014 found live</text>')
        else:
            for i, line in enumerate(_wrap(c.purpose or "(no description)", 30, 2)):
                o.append(f'<text x="{x + 14}" y="{y + 45 + i * 15}" font-size="11" fill="#555b66">{escape(line)}</text>')

    ly = content_height + 18
    legend = [("#c0392b", "dashed", "Trust boundary \u2014 untrusted data enters a privileged component"),
              ("#c0392b", "solid", "Untrusted input source"), ("#e58a00", "solid", "Undocumented component, found live")]
    o.append(f'<rect x="{PAD_SIDE}" y="{ly - 20}" width="{width - 2 * PAD_SIDE}" height="{legend_h - 16}" rx="8" fill="#f7f8fa" stroke="#e4e7ec"/>')
    lx = PAD_SIDE + 18
    for col, kind, text in legend:
        if kind == "dashed":
            o.append(f'<line x1="{lx}" y1="{ly}" x2="{lx + 26}" y2="{ly}" stroke="{col}" stroke-width="2" stroke-dasharray="6,3"/>')
        elif text.startswith("Untrusted"):
            o.append(f'<rect x="{lx}" y="{ly - 7}" width="22" height="14" rx="3" fill="#fff" stroke="{col}" stroke-width="2"/>')
        else:
            o.append(f'<rect x="{lx}" y="{ly - 7}" width="22" height="14" rx="3" fill="#fff" stroke="{col}" stroke-width="2"/>')
        o.append(f'<text x="{lx + 34}" y="{ly + 4}" font-size="11" fill="#444">{escape(text)}</text>')
        ly += 20
    o.append("</svg>")
    return "\n".join(o)
