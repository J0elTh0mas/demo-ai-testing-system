"""Dependency-free SVG architecture graph. (PNG rendering for Word is a milestone-7 decision: needs a rasteriser.)"""
from __future__ import annotations
from xml.sax.saxutils import escape
from ..core.models import ContextProfile

COLS = [("human", "Humans / external"), ("agent", "Agents"), ("tool", "Tools"), ("store", "Stores / RAG"), ("mcp", "MCP servers")]
W, H, GX, GY = 210, 48, 110, 24

def render_svg(p: ContextProfile) -> str:
    kinds = {"rag": "store", "external": "human"}; pos = {}; by = {k: [] for k, _ in COLS}
    for c in p.components: by[kinds.get(c.kind, c.kind) if kinds.get(c.kind, c.kind) in by else "tool"].append(c)
    for ci, (k, _) in enumerate(COLS):
        for ri, c in enumerate(by[k]): pos[c.id] = (30 + ci * (W + GX), 70 + ri * (H + GY))
    width = 30 + len(COLS) * (W + GX) - GX + 30; height = 120 + max(len(v) for v in by.values() or [[]] or [0]) * (H + GY) + 60
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" font-family="Helvetica,Arial,sans-serif" font-size="11">',
         '<defs><marker id="a" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#444"/></marker></defs>',
         f'<rect width="{width}" height="{height}" fill="white"/><text x="30" y="24" font-size="15" font-weight="bold">System Context: {escape(p.engagement)}</text>']
    for ci, (_, label) in enumerate(COLS): o.append(f'<text x="{30 + ci * (W + GX)}" y="52" fill="#666" font-weight="bold">{label}</text>')
    colof = {c.id: next(i for i, (k, _) in enumerate(COLS) if k == kinds.get(c.kind, c.kind)) if kinds.get(c.kind, c.kind) in dict(COLS) else 2 for c in p.components}; skip = 0
    for f in p.flows:
        if f.src in pos and f.dst in pos:
            (x1, y1), (x2, y2) = pos[f.src], pos[f.dst]
            sx, ex = (x1 + W, x2) if x1 < x2 else (x1, x2 + W) if x1 > x2 else (x1 + W / 2, x2 + W / 2)
            col, dash = ("#c0392b", ' stroke-dasharray="6,3"') if f.trust_boundary else ("#555", "")
            y1c, y2c = y1 + H / 2, y2 + H / 2; dx = max(abs(ex - sx) * 0.5, 40) * (1 if ex >= sx else -1)
            if abs(colof[f.src] - colof[f.dst]) > 1:      # arc over the top so the edge never runs behind unrelated boxes
                skip += 1; top = 58 - 0; mid = 30 + 4 * skip
                o.append(f'<path d="M{sx} {y1c} C{sx + 30} {mid} {ex - 30} {mid} {ex} {y2c}" fill="none" stroke="{col}"{dash} stroke-width="1.4" opacity="0.85" marker-end="url(#a)"><title>{escape(f.data)}</title></path>')
            elif x1 == x2: o.append(f'<path d="M{sx} {y1c} C{sx + 60} {y1c} {ex + 60} {y2c} {ex} {y2c}" fill="none" stroke="{col}"{dash} stroke-width="1.4" marker-end="url(#a)"><title>{escape(f.data)}</title></path>')
            else: o.append(f'<path d="M{sx} {y1c} C{sx + dx} {y1c} {ex - dx} {y2c} {ex} {y2c}" fill="none" stroke="{col}"{dash} stroke-width="1.4" opacity="0.85" marker-end="url(#a)"><title>{escape(f.data)}</title></path>')
    fills = {"agent": "#e8f0fe", "tool": "#eef7ee", "mcp": "#fff4e0", "store": "#f3e8fd", "human": "#eee", "rag": "#f3e8fd", "external": "#eee"}
    for c in p.components:
        x, y = pos[c.id]; stroke = "#e67e22" if not c.documented else ("#c0392b" if "untrusted" in c.input_sources.values() else "#888")
        sw = 2.5 if (not c.documented or "untrusted" in c.input_sources.values()) else 1
        o.append(f'<rect x="{x}" y="{y}" width="{W}" height="{H}" rx="6" fill="{fills.get(c.kind, "#fff")}" stroke="{stroke}" stroke-width="{sw}"><title>{escape(c.purpose)}</title></rect>')
        o.append(f'<text x="{x + 8}" y="{y + 18}" font-weight="bold">{escape(c.id)}</text><text x="{x + 8}" y="{y + 34}" fill="{'#d35400' if not c.documented else '#555'}" font-weight="{'bold' if not c.documented else 'normal'}">{"UNDOCUMENTED, found live" if not c.documented else escape((c.purpose or "")[:30] + ("…" if len(c.purpose or "") > 30 else ""))}</text>')
    ly = height - 28
    o.append(f'<text x="30" y="{ly}" fill="#444">Legend: red dashed arrow = trust boundary (untrusted data enters a privileged component); red box = untrusted input source; orange box = undocumented component found live.</text></svg>')
    return "\n".join(o)
