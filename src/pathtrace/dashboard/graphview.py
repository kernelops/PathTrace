# ruff: noqa: E501  (the page below is JavaScript and CSS, which is easier to read on long lines)
"""Interactive block-diagram graphs for the dashboard (drawn by vis-network, which ships with `pyvis`).

`show(st, data, height=...)` draws the data from `views.chain` or `views.attack_graph`:

* boxes for accounts' resources, coloured by kind, joined by arrows labelled with the relationship;
* drag a box, scroll to zoom, drag the background to pan, use the on-screen buttons or the keyboard;
* hover for details, click a box or an arrow to see what it is and which attack paths use it, which are
  then highlighted and the rest dimmed;
* pick a whole attack path from the list, or search for a resource by name.

The graph runs inside an iframe, with no network access: the library is read from the installed `pyvis`
package and inlined. Names from the account reach the page only as JSON (escaped so it cannot close the script
tag) and are shown with `textContent` or on the canvas, never as HTML.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

KINDS: dict[str, dict[str, str]] = {
    "entry": {"label": "entry point", "icon": "🌐", "fill": "#4c0519", "border": "#f43f5e"},
    "identity": {"label": "user / identity", "icon": "👤", "fill": "#451a03", "border": "#f59e0b"},
    "role": {"label": "IAM role", "icon": "🔑", "fill": "#2e1065", "border": "#a78bfa"},
    "network": {"label": "network / API", "icon": "🛡️", "fill": "#082f49", "border": "#38bdf8"},
    "compute": {"label": "server / function", "icon": "🖥️", "fill": "#083344", "border": "#22d3ee"},
    "data": {"label": "data", "icon": "🗄️", "fill": "#022c22", "border": "#34d399"},
    "other": {"label": "other", "icon": "◻️", "fill": "#1e293b", "border": "#94a3b8"},
}


@lru_cache(maxsize=1)
def _library() -> str:
    """The vis-network script, from the installed pyvis package (a dependency of the dashboard extra)."""
    import pyvis

    base = Path(pyvis.__file__).parent / "lib"
    for version in ("vis-9.1.2", "vis-9.0.4"):
        file = base / version / "vis-network.min.js"
        if file.is_file():
            return file.read_text(encoding="utf-8").replace("</script", "<\\/script")
    raise FileNotFoundError(
        "vis-network.min.js was not found in the pyvis package: pip install 'pathtrace[dashboard]'"
    )


def _json(data: Any) -> str:
    """JSON that is safe inside a <script> tag: ASCII only, and no `<`, `>` or `&`."""
    text = json.dumps(data, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def graph_html(data: dict[str, Any], height: int = 420) -> str:
    """The whole page for one graph, as a string."""
    used = {n.get("kind", "other") for n in data["nodes"]}
    payload = {**data, "kinds": {k: v for k, v in KINDS.items() if k in used or k == "other"}}
    values = {"HEIGHT": str(int(height)), "DATA": _json(payload), "LIBRARY": _library()}
    # One pass over the template, so text inside the data or the library is never mistaken for a marker.
    return re.sub(r"__(HEIGHT|DATA|LIBRARY)__", lambda m: values[m.group(1)], _TEMPLATE)


def show(st: Any, data: dict[str, Any] | None, *, height: int = 420) -> None:
    """Draw a graph on the page. Falls back to a message when there is nothing to draw."""
    if not data or not data["nodes"]:
        st.info("There is nothing to draw here.")
        return
    page = graph_html(data, height)
    if hasattr(st, "iframe"):
        st.iframe(page, height=height + 6)
    else:  # Streamlit before st.iframe
        from streamlit.components.v1 import html

        html(page, height=height + 6, scrolling=False)


_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8">
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  html, body { margin: 0; background: transparent; color: #e2e8f0;
               font: 13px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
  #wrap { display: flex; flex-direction: column; height: __HEIGHT__px; background: #0b1120;
          border: 1px solid #1e293b; border-radius: 10px; overflow: hidden; }
  #bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; padding: 8px 10px;
         border-bottom: 1px solid #1e293b; }
  input, select, button { background: #131c31; color: #e2e8f0; border: 1px solid #334155;
                          border-radius: 6px; padding: 5px 9px; font: inherit; }
  input { width: 170px; } select { max-width: 330px; }
  button { cursor: pointer; } button:hover, select:hover, input:focus { border-color: #22d3ee; outline: none; }
  #legend { margin-left: auto; display: flex; flex-wrap: wrap; gap: 4px 12px; color: #94a3b8; font-size: 12px; }
  .chip { display: inline-flex; align-items: center; gap: 5px; }
  .dot { width: 11px; height: 11px; border-radius: 3px; border: 2px solid; display: inline-block; }
  #main { display: flex; flex: 1; min-height: 0; }
  #net { flex: 1; min-width: 0; }
  #side { width: 280px; border-left: 1px solid #1e293b; padding: 12px; overflow: auto; }
  #side h3 { margin: 0 0 4px; font-size: 14px; word-break: break-word; }
  #side .sub { color: #94a3b8; margin-bottom: 8px; }
  #side .row { margin: 3px 0; word-break: break-word; }
  #side .row b { color: #94a3b8; font-weight: 600; }
  .route { display: block; width: 100%; text-align: left; margin: 4px 0; }
  .route small { color: #94a3b8; }
  .fix { color: #fca5a5; }
  .hint { color: #64748b; }
  div.vis-tooltip { position: absolute; }
  @media (max-width: 760px) { #side, #legend, #details { display: none !important; } }  /* in a narrow space the diagram gets the room */
</style></head>
<body>
<div id="wrap">
  <div id="bar">
    <input id="find" type="search" placeholder="Find a resource..." aria-label="Find a resource">
    <select id="pick" aria-label="Highlight an attack path"></select>
    <button id="fit" type="button">Fit to screen</button>
    <button id="reset" type="button">Show everything</button>
    <button id="details" type="button">Details</button>
    <div id="legend"></div>
  </div>
  <div id="main"><div id="net"></div><div id="side"></div></div>
</div>
<script>__LIBRARY__</script>
<script>
const DATA = __DATA__;
const kinds = DATA.kinds;
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text;
                                  if (cls) e.className = cls; return e; };
const tip = (text) => { const d = el('div', text);
  d.style.cssText = 'white-space:pre-line;max-width:320px;padding:6px 9px;background:#0f172a;color:#e2e8f0;' +
                    'border:1px solid #334155;border-radius:6px;font:12px system-ui,sans-serif';
  return d; };

let focusNodes = null;  // the boxes to keep in view when the panel opens or closes
const byNode = Object.fromEntries(DATA.nodes.map((n) => [n.id, n]));
const byEdge = Object.fromEntries(DATA.edges.map((e) => [e.id, e]));
const hasLevels = DATA.nodes.every((n) => n.level !== undefined && n.level !== null);
const shortLabel = (s) => (s.length > 40 ? s.slice(0, 39) + '…' : s);
const EDGE_COLOUR = { cut: '#ef4444', removed: '#64748b', conditional: '#94a3b8', normal: '#64748b' };

function nodeOptions(n, on) {
  const k = kinds[n.kind] || kinds.other;
  const target = n.role === 'target';
  const extra = DATA.merged && n.paths > 1 ? '\\n' + n.paths + ' paths' : '';
  return {
    id: n.id, label: k.icon + ' ' + shortLabel(n.label) + extra, shape: 'box', opacity: on ? 1 : 0.14,
    margin: { top: 9, bottom: 9, left: 12, right: 12 }, shapeProperties: { borderRadius: 8 },
    widthConstraint: { maximum: 150 },
    borderWidth: target ? 4 : 2, borderWidthSelected: 4,
    color: { background: k.fill, border: k.border,
             highlight: { background: k.fill, border: '#ffffff' }, hover: { background: k.fill, border: '#ffffff' } },
    font: { color: on ? '#e2e8f0' : 'rgba(226,232,240,0.3)', size: 14, face: 'system-ui, sans-serif' },
    shadow: target ? { enabled: true, color: k.border, size: 16, x: 0, y: 0 } : { enabled: false },
    title: tip(n.id + '\\n' + k.label + (n.paths ? '\\n' + n.paths + ' attack path(s) through it' : '')),
  };
}

function edgeOptions(e, on) {
  const label = e.status === 'cut' ? e.label + '  (cheapest fix)' : e.label;
  const lines = [e.src + ' -> ' + e.dst, e.label, e.status === 'cut' ? 'cheapest fix: remove this edge' :
                 e.status === 'removed' ? 'removed by the fix' : ''];
  if (e.fix) lines.push('fix: ' + e.fix + (e.fix_cost != null ? ' (cost ' + e.fix_cost + ')' : ''));
  if (DATA.merged) lines.push(e.paths + ' attack path(s) use it');
  return {
    id: e.id, from: e.src, to: e.dst, label, arrows: { to: { enabled: true, scaleFactor: 0.9 } },
    width: e.status === 'cut' ? 4 : Math.min(1.5 + e.paths * 0.4, 5),
    dashes: e.status === 'removed' || e.status === 'conditional' ? [7, 6] : false,
    color: { color: EDGE_COLOUR[e.status] || '#64748b', highlight: '#22d3ee', hover: '#22d3ee', opacity: on ? 1 : 0.07 },
    font: { color: on ? '#cbd5e1' : 'rgba(203,213,225,0.12)', size: 11, strokeWidth: on ? 4 : 0, strokeColor: '#0b1120',
            align: 'middle' },
    smooth: { type: 'cubicBezier', forceDirection: 'horizontal', roundness: 0.45 },
    title: tip(lines.filter(Boolean).join('\\n')),
  };
}

const nodes = new vis.DataSet(DATA.nodes.map((n) => {
  const o = nodeOptions(n, true); if (hasLevels) o.level = n.level; return o; }));
const edges = new vis.DataSet(DATA.edges.map((e) => edgeOptions(e, true)));
const network = new vis.Network($('net'), { nodes, edges }, {
  layout: { hierarchical: { enabled: true, direction: 'LR', sortMethod: hasLevels ? 'hubsize' : 'directed',
            levelSeparation: 270, nodeSpacing: 78, treeSpacing: 90, edgeMinimization: true,
            parentCentralization: true } },
  physics: false,
  interaction: { hover: true, tooltipDelay: 60, navigationButtons: true, keyboard: { enabled: true, bindToWindow: false },
                 dragNodes: true, zoomView: true, dragView: true },
});
window.network = network;

// ----- highlighting -----
function highlight(nodeIds, edgeIds) {
  const ns = new Set(nodeIds), es = new Set(edgeIds);
  nodes.update(DATA.nodes.map((n) => { const o = nodeOptions(n, ns.has(n.id)); delete o.title; return o; }));
  edges.update(DATA.edges.map((e) => { const o = edgeOptions(e, es.has(e.id)); delete o.title; return o; }));
}
function reset() {
  highlight(DATA.nodes.map((n) => n.id), DATA.edges.map((e) => e.id));
  focusNodes = null; network.unselectAll(); $('pick').value = ''; showHelp();
  if (DATA.merged && typeof setSide === 'function' && side.style.display !== 'none') setSide(false, true);
}
function routeButton(p) {
  const b = el('button'); b.type = 'button'; b.className = 'route';
  b.appendChild(document.createTextNode(p.label)); b.appendChild(el('br'));
  b.appendChild(el('small', p.id));
  b.onclick = () => showPath(p); return b;
}
function panel(title, sub) {
  const s = $('side'); s.replaceChildren(); s.appendChild(el('h3', title));
  if (sub) s.appendChild(el('div', sub, 'sub')); return s;
}
function row(parent, name, value) {
  const r = el('div', undefined, 'row'); r.appendChild(el('b', name + ': ')); r.appendChild(document.createTextNode(value));
  parent.appendChild(r); return r;
}
function showHelp() {
  const s = panel('How to read this', DATA.merged ? 'Every attack path in this scan, merged.' : 'One attack path.');
  [['Boxes', 'resources in the account, coloured by kind'], ['Arrows', 'what lets the attacker move on'],
   ['Red arrow', 'the cheapest fix: remove it and the path is broken'],
   ['Dashed grey', 'removed by a fix, or conditional'],
   ['Click', 'a box or an arrow to trace the attack paths that use it'],
   ['Drag', 'a box to move it, the background to pan; scroll to zoom']].forEach(([a, b]) => row(s, a, b));
}
function showPath(p) {
  focusNodes = p.nodes; openSide(); highlight(p.nodes, p.edges); network.fit({ nodes: p.nodes, animation: { duration: 400 } }); $('pick').value = p.id;
  const s = panel(p.label, p.id);
  row(s, 'Risk', p.score.toFixed(1) + ' (' + p.band + ')');
  row(s, 'Route', p.nodes.map((n) => byNode[n].label).join('  ->  '));
  row(s, 'Cheapest fix', p.cut.join('; ') || 'no edge on this path can be removed').className = 'row fix';
}
function pathsThrough(test) { return DATA.paths.filter(test); }
function showNode(id) {
  openSide();
  const n = byNode[id], k = kinds[n.kind] || kinds.other, ps = pathsThrough((p) => p.nodes.includes(id));
  const nodeIds = new Set([id]), edgeIds = new Set();
  ps.forEach((p) => { p.nodes.forEach((x) => nodeIds.add(x)); p.edges.forEach((x) => edgeIds.add(x)); });
  if (!ps.length) DATA.edges.forEach((e) => { if (e.src === id || e.dst === id) { edgeIds.add(e.id); nodeIds.add(e.src); nodeIds.add(e.dst); } });
  highlight([...nodeIds], [...edgeIds]);
  const s = panel(n.label, k.icon + ' ' + k.label); row(s, 'Id', id);
  row(s, 'Attack paths through it', String(ps.length));
  ps.forEach((p) => s.appendChild(routeButton(p)));
}
function showEdge(id) {
  openSide();
  const e = byEdge[id], ps = pathsThrough((p) => p.edges.includes(id));
  const nodeIds = new Set([e.src, e.dst]), edgeIds = new Set([id]);
  ps.forEach((p) => { p.nodes.forEach((x) => nodeIds.add(x)); p.edges.forEach((x) => edgeIds.add(x)); });
  highlight([...nodeIds], [...edgeIds]);
  const s = panel(e.label, byNode[e.src].label + '  ->  ' + byNode[e.dst].label);
  row(s, 'Status', e.status === 'cut' ? 'the cheapest fix for the paths it is on' : e.status);
  if (e.fix) row(s, 'Fix', e.fix + (e.fix_cost != null ? ' (cost ' + e.fix_cost + ')' : ''));
  row(s, 'Attack paths using it', String(ps.length));
  ps.forEach((p) => s.appendChild(routeButton(p)));
}

network.on('click', (p) => {
  if (p.nodes.length) showNode(p.nodes[0]);
  else if (p.edges.length) showEdge(p.edges[0]);
  else reset();
});

// ----- the toolbar -----
const pick = $('pick');
if (DATA.paths.length > 1) {
  pick.appendChild(new Option('Highlight an attack path...', ''));
  DATA.paths.forEach((p) => pick.appendChild(new Option(p.label, p.id)));
  pick.onchange = () => { const p = DATA.paths.find((x) => x.id === pick.value); if (p) showPath(p); else reset(); };
} else { pick.style.display = 'none'; $('reset').style.display = DATA.nodes.length > 1 ? '' : 'none'; }
if (DATA.nodes.length < 7) $('find').style.display = 'none';
$('fit').onclick = () => fitView(400);
$('reset').onclick = reset;
$('find').oninput = (ev) => {
  const q = ev.target.value.trim().toLowerCase(); if (!q) { reset(); return; }
  const hit = DATA.nodes.find((n) => n.id.toLowerCase().includes(q) || n.label.toLowerCase().includes(q));
  if (hit) { network.selectNodes([hit.id]); network.focus(hit.id, { scale: 1, animation: { duration: 400 } }); showNode(hit.id); }
};
const legend = $('legend');
Object.keys(kinds).forEach((key) => {
  if (key === 'other' && !DATA.nodes.some((n) => n.kind === 'other')) return;
  const chip = el('span', undefined, 'chip'), dot = el('span', undefined, 'dot');
  dot.style.background = kinds[key].fill; dot.style.borderColor = kinds[key].border;
  chip.appendChild(dot); chip.appendChild(document.createTextNode(kinds[key].label)); legend.appendChild(chip);
});
showHelp();
const side = $('side');
function fitView(ms) {  // fit the focused boxes, or everything; `nodes` must be an array, so it is only set when there is a focus
  const o = { animation: ms ? { duration: ms } : false };
  if (focusNodes) o.nodes = focusNodes;
  network.fit(o);
}
function setSide(open, refit) {
  side.style.display = open ? '' : 'none'; $('details').textContent = open ? 'Hide details' : 'Details';
  if (refit) setTimeout(() => { network.redraw(); fitView(300); }, 60);
}
const openSide = () => { if (side.style.display === 'none') setSide(true, true); };
setSide(false, false);  // the diagram gets the whole width until something is clicked; the Details button opens the panel
$('details').onclick = () => setSide(side.style.display === 'none', true);
network.once('afterDrawing', () => fitView(0));
setTimeout(() => { network.redraw(); fitView(0); }, 200);  // again once the page has settled to its real size
// An iframe in a hidden tab has no size until it is shown; fit again then, unless the person has moved the view.
let moved = false;
['dragStart', 'zoom', 'click'].forEach((ev) => network.on(ev, () => { moved = true; }));
window.addEventListener('resize', () => { network.redraw(); if (!moved) fitView(0); });
</script></body></html>
"""
