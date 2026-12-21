// Measurements run inside the page by tests/web/browser_check.py. They read what was drawn: text colours
// against the colour behind them, font sizes, chart bars, line paths, graph nodes and overlaps.
// Injected before every page load as window.__pt. Nothing here changes the page.
window.__pt = (() => {
  const parseColor = (text) => {
    let m = /^rgba?\(([^)]+)\)$/.exec(text || "");
    if (m) {
      const p = m[1].split(/[\s,/]+/).filter(Boolean).map(Number);
      return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
    }
    m = /^color\(srgb ([^)]+)\)$/.exec(text || "");
    if (m) {
      const p = m[1].split(/[\s/]+/).filter(Boolean).map(Number);
      return [p[0] * 255, p[1] * 255, p[2] * 255, p.length > 3 ? p[3] : 1];
    }
    return null;
  };
  const over = (top, bottom) => {
    const a = top[3];
    return [top[0] * a + bottom[0] * (1 - a), top[1] * a + bottom[1] * (1 - a), top[2] * a + bottom[2] * (1 - a), 1];
  };
  const channel = (v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  const luminance = (c) => 0.2126 * channel(c[0]) + 0.7152 * channel(c[1]) + 0.0722 * channel(c[2]);
  const ratio = (a, b) => {
    const la = luminance(a);
    const lb = luminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  };
  const css = (c) => `rgb(${Math.round(c[0])}, ${Math.round(c[1])}, ${Math.round(c[2])})`;

  const shown = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== "hidden" && cs.display !== "none";
  };
  const opacityOf = (el) => {
    let o = 1;
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) o *= parseFloat(getComputedStyle(e).opacity);
    return o;
  };

  const htmlBackground = (el) => {
    const layers = [];
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const c = parseColor(getComputedStyle(e).backgroundColor);
      if (c && c[3] > 0) {
        layers.push(c);
        if (c[3] >= 1) break;
      }
    }
    let base = [255, 255, 255, 1];
    for (const c of layers.reverse()) base = over(c, base);
    return base;
  };

  // The colour behind SVG text: shapes drawn earlier in the same svg that cover the text's centre, over the
  // HTML background of the svg. Shapes inside clip paths and definitions are never drawn, so they are skipped.
  const svgBackground = (text) => {
    const svg = text.ownerSVGElement;
    const box = text.getBoundingClientRect();
    const cx = box.left + box.width / 2;
    const cy = box.top + box.height / 2;
    let base = htmlBackground(svg.parentElement);
    for (const shape of svg.querySelectorAll("rect, path, circle, polygon")) {
      if (shape.closest("defs, clipPath, mask, text")) continue;
      if (!(shape.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING)) continue;
      const cs = getComputedStyle(shape);
      const fill = parseColor(cs.fill);
      if (!fill || fill[3] === 0) continue;
      const r = shape.getBoundingClientRect();
      if (r.width < 1 || r.height < 1 || cx < r.left || cx > r.right || cy < r.top || cy > r.bottom) continue;
      const alpha = fill[3] * parseFloat(cs.fillOpacity) * parseFloat(cs.opacity);
      base = over([fill[0], fill[1], fill[2], alpha], base);
    }
    return base;
  };

  const categoryOf = (el) => {
    if (el.closest("svg")) return "chart text";
    if (el.closest("td")) return "table cells";
    if (el.closest("th")) return "table headers";
    if (el.closest(".badge, .chip, .tab-count, .toggle-chip")) return "badges and chips";
    if (el.closest("button, select, input, .btn")) return "controls";
    if (el.closest(".tip, .chart-tooltip")) return "tooltips";
    if (el.closest(".drawer")) return "drawer";
    if (el.closest(".json-tree, .code")) return "code and JSON";
    return "body text";
  };

  const label = (el) => {
    const tag = el.tagName.toLowerCase();
    const cls = (typeof el.className === "string" ? el.className : el.className.baseVal || "").trim().split(/\s+/)[0];
    return cls ? `${tag}.${cls}` : tag;
  };

  const textElements = () => {
    const found = new Set();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.nodeValue.trim()) continue;
      const el = node.parentElement;
      if (!el || el.closest("script, style, option, noscript, .sr-only, [aria-hidden='true']")) continue;
      found.add(el);
    }
    // Inputs and selects draw their own text.
    for (const el of document.querySelectorAll("input:not([type=checkbox]):not([type=radio]), select")) found.add(el);
    return [...found];
  };

  // Contrast and font size of every piece of visible text on the page.
  const text = () => {
    const categories = {};
    const skipped = [];
    let total = 0;
    for (const el of textElements()) {
      if (!shown(el)) continue;
      const cs = getComputedStyle(el);
      const svgText = el.closest("svg") !== null;
      if (opacityOf(el) < 0.99 || el.closest(":disabled")) {
        skipped.push(`${label(el)}: ${(el.textContent || "").trim().slice(0, 30)}`);
        continue;
      }
      const fgRaw = parseColor(svgText ? cs.fill : cs.color);
      if (!fgRaw) continue;
      const owner = svgText ? el.closest("text") || el : el;
      const bg = svgText && owner.ownerSVGElement ? svgBackground(owner) : htmlBackground(el);
      const fg = over(fgRaw, bg);
      const r = ratio(fg, bg);
      const size = parseFloat(cs.fontSize);
      const name = categoryOf(el);
      const entry = categories[name] || (categories[name] = { n: 0, min_ratio: 99, min_size: 999, low_contrast: [], small: [] });
      entry.n += 1;
      total += 1;
      const sample = `${label(el)} "${(["INPUT", "SELECT", "TEXTAREA"].includes(el.tagName) ? String(el.value) : el.textContent || "").trim().slice(0, 28)}"`;
      if (r < entry.min_ratio) entry.min_ratio = Math.round(r * 100) / 100;
      if (size < entry.min_size) entry.min_size = size;
      if (r < 4.5 && entry.low_contrast.length < 8) entry.low_contrast.push(`${sample} ${css(fg)} on ${css(bg)} = ${r.toFixed(2)}`);
      if (size < 11 && entry.small.length < 8) entry.small.push(`${sample} ${size}px`);
    }
    return { total, categories, skipped: skipped.slice(0, 12), skipped_count: skipped.length };
  };

  // Boxes that overlap, or sit closer than `gap` pixels: axis labels that touch are as unreadable as ones on top.
  const overlaps = (rects, gap = 3) => {
    let n = 0;
    for (let i = 0; i < rects.length; i += 1) {
      for (let j = i + 1; j < rects.length; j += 1) {
        const a = rects[i];
        const b = rects[j];
        const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (w + gap > 1 && h > 1) n += 1;
      }
    }
    return n;
  };

  const rectOf = (el) => {
    const r = el.getBoundingClientRect();
    return { left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width, height: r.height };
  };


  // Real intersections between boxes (more than half a pixel each way), in screen pixels.
  const intersections = (rects) => {
    let n = 0;
    for (let i = 0; i < rects.length; i += 1) {
      for (let j = i + 1; j < rects.length; j += 1) {
        const a = rects[i];
        const b = rects[j];
        const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (w > 0.5 && h > 0.5) n += 1;
      }
    }
    return n;
  };
  const crossing = (as, bs) => {
    let n = 0;
    for (const a of as) {
      for (const b of bs) {
        const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (w > 0.5 && h > 0.5) n += 1;
      }
    }
    return n;
  };
  const viewportScale = (stage) => {
    const vp = stage.querySelector(".react-flow__viewport");
    if (!vp) return 1;
    const m = /matrix\(([^)]+)\)/.exec(getComputedStyle(vp).transform || "");
    return m ? Number(m[1].split(",")[0]) : 1;
  };
  // What a graph drew: node and edge elements, their boxes, label font and contrast on the node fill,
  // clipped text, overlaps, edge strokes, and the colours the theme gave them.
  const graphInfo = (stage) => {
    const nodeEls = [...stage.querySelectorAll(".react-flow__node")];
    const edgeEls = [...stage.querySelectorAll(".react-flow__edge")];
    const scale = viewportScale(stage);
    const nodes = nodeEls.map((wrap) => {
      const node = wrap.querySelector(".pt-node");
      const label = wrap.querySelector(".pt-node-label");
      const meta = wrap.querySelector(".pt-node-meta");
      const cs = node ? getComputedStyle(node) : null;
      const lcs = label ? getComputedStyle(label) : null;
      const fill = cs ? parseColor(cs.backgroundColor) : null;
      const fg = lcs ? parseColor(lcs.color) : null;
      const box = rectOf(wrap);
      const css = node ? node.offsetWidth : 0;
      const badge = wrap.querySelector(".pt-badge");
      let badgeRatio = null;
      if (badge && fill) {
        const bs = getComputedStyle(badge);
        const bbg = parseColor(bs.backgroundColor);
        const base = bbg ? over(bbg, [fill[0], fill[1], fill[2], 1]) : fill;
        const bfg = parseColor(bs.color);
        if (bfg) badgeRatio = ratio(bfg, base);
      }
      return {
        id: node ? node.getAttribute("data-node") : wrap.getAttribute("data-id"),
        kind: node ? node.getAttribute("data-kind") : null,
        role: node ? node.getAttribute("data-role") : null,
        state: node ? node.getAttribute("data-state") : null,
        selected: node ? node.getAttribute("data-selected") === "true" : false,
        box,
        font_px: lcs ? parseFloat(lcs.fontSize) : null,
        meta_font_px: meta ? parseFloat(getComputedStyle(meta).fontSize) : null,
        scale: css > 0 ? box.width / css : null,
        fill: cs ? cs.backgroundColor : null,
        color: lcs ? lcs.color : null,
        contrast: fill && fg ? ratio(over(fg, [fill[0], fill[1], fill[2], 1]), fill) : null,
        badge_contrast: badgeRatio,
        clipped: node ? node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1 : false,
        meta_clipped: meta ? meta.scrollWidth > meta.clientWidth + 1 : false,
        label_text: label ? label.textContent : "",
        badges: [...wrap.querySelectorAll(".pt-badge")].map((b) => b.getAttribute("data-badge")),
        paths: node ? Number(node.getAttribute("data-paths")) : null,
      };
    });
    const edges = edgeEls.map((wrap) => {
      const group = wrap.querySelector(".pt-edge");
      const line = wrap.querySelector(".pt-edge-line");
      const cs = line ? getComputedStyle(line) : null;
      const box = line ? line.getBoundingClientRect() : null;
      const marker = line ? line.getAttribute("marker-end") : null;
      return {
        id: wrap.getAttribute("data-id"),
        status: group ? group.getAttribute("data-status") : null,
        type: group ? group.getAttribute("data-type") : null,
        state: group ? group.getAttribute("data-state") : null,
        stroke: cs ? cs.stroke : null,
        dash: cs ? cs.strokeDasharray : null,
        width: cs ? parseFloat(cs.strokeWidth) : null,
        drawn: !!box && (box.width > 1 || box.height > 1) && (line.getAttribute("d") || "").length > 4,
        arrow: !!marker && marker.includes("url(#"),
      };
    });
    const labelEls = [...stage.querySelectorAll(".pt-edge-label")];
    const labels = labelEls.map((el) => ({
      id: el.getAttribute("data-edge-label"),
      text: el.textContent,
      status: el.getAttribute("data-status"),
      box: rectOf(el),
      font_px: parseFloat(getComputedStyle(el).fontSize),
      bg: getComputedStyle(el).backgroundColor,
      color: getComputedStyle(el).color,
      clipped: el.scrollWidth > el.clientWidth + 1,
    }));
    const nodeBoxes = nodes.map((n) => n.box);
    const labelBoxes = labels.map((l) => l.box);
    const stageBox = rectOf(stage);
    const readout = stage.parentElement ? stage.parentElement.parentElement : null;
    const toolbar = readout ? readout.querySelector("[data-graph-readout]") : null;
    return {
      id: stage.getAttribute("data-graph-id"),
      stage_box: stageBox,
      data_nodes: Number(stage.getAttribute("data-nodes")),
      data_edges: Number(stage.getAttribute("data-edges")),
      total_nodes: Number(stage.getAttribute("data-total-nodes")),
      total_edges: Number(stage.getAttribute("data-total-edges")),
      zoom: scale,
      readout: toolbar ? toolbar.textContent : null,
      nodes,
      edges,
      labels,
      node_overlaps: intersections(nodeBoxes),
      label_overlaps: intersections(labelBoxes),
      label_node_overlaps: crossing(labelBoxes, nodeBoxes),
      highlighted: nodes.filter((n) => n.state === "highlight").length,
      dimmed: nodes.filter((n) => n.state === "dim").length,
      highlighted_edges: edges.filter((e) => e.state === "highlight").length,
      note: (stage.querySelector("[data-graph-note]") || {}).textContent || null,
      minimap: !!stage.querySelector(".react-flow__minimap"),
      controls: stage.querySelectorAll(".react-flow__controls-button").length,
      tip: (() => {
        const tip = stage.querySelector("[data-graph-tip]");
        return tip ? { kind: tip.getAttribute("data-graph-tip"), text: tip.textContent } : null;
      })(),
      detail: (() => {
        const panel = stage.parentElement.querySelector('[data-panel="graph-detail"]');
        if (!panel) return null;
        return {
          kind: panel.getAttribute("data-selected-kind"),
          id: panel.getAttribute("data-selected-id"),
          text: panel.innerText,
          attrs: [...panel.querySelectorAll("[data-attr]")].map((e) => e.getAttribute("data-attr")),
          techniques: panel.querySelectorAll("[data-technique]").length,
        };
      })(),
    };
  };
  const charts = () =>
    [...document.querySelectorAll("[data-chart]")].map((el) => {
      const kind = el.getAttribute("data-chart");
      const info = { kind, label: el.getAttribute("aria-label") || "", box: rectOf(el), bars: [], texts_overlapping: 0 };
      const svg = el.querySelector("svg.recharts-surface");
      if (svg) {
        info.svg = { width: svg.getBoundingClientRect().width, height: svg.getBoundingClientRect().height };
        info.bars = [...svg.querySelectorAll(".recharts-bar-rectangle")].map((g) => {
          const shape = g.querySelector("path, rect") || g;
          const r = shape.getBoundingClientRect();
          return { w: r.width, h: r.height, fill: getComputedStyle(shape).fill, fill_attr: shape.getAttribute("fill") };
        });
        info.lines = [...svg.querySelectorAll(".recharts-line-curve")].map((p) => ({
          d_length: (p.getAttribute("d") || "").length,
          stroke: getComputedStyle(p).stroke,
          hidden: p.closest(".recharts-line") === null,
        }));
        info.dots = svg.querySelectorAll(".recharts-line-dot").length;
        const groups = [...svg.querySelectorAll(".recharts-cartesian-axis")];
        for (const axis of groups) {
          info.texts_overlapping += overlaps([...axis.querySelectorAll(".recharts-cartesian-axis-tick text")].map(rectOf));
        }
        info.axis_ticks = svg.querySelectorAll(".recharts-cartesian-axis-tick-value").length;
        info.tick_fill = (() => {
          const t = svg.querySelector(".recharts-cartesian-axis-tick-value");
          return t ? getComputedStyle(t).fill : null;
        })();
        info.grid_stroke = (() => {
          const l = svg.querySelector(".recharts-cartesian-grid line");
          return l ? getComputedStyle(l).stroke : null;
        })();
      }
      if (kind === "graph") {
        info.graph = graphInfo(el);
      }
      if (kind === "scatter") {
        const dots = [...el.querySelectorAll("circle[data-point]")];
        info.dots_list = dots.map((c) => ({
          key: c.getAttribute("data-point"),
          band: c.getAttribute("data-band"),
          x: Number(c.getAttribute("data-x")),
          y: Number(c.getAttribute("data-y")),
          fill: getComputedStyle(c).fill,
          box: rectOf(c),
        }));
        info.dot_overlaps = intersections(info.dots_list.map((d) => d.box));
        info.texts_overlapping = Math.max(info.texts_overlapping, 0);
      }
      if (kind === "timeline") {
        const markers = [...el.querySelectorAll(".timeline-marker")];
        info.markers = markers.map((m) => ({
          index: Number(m.getAttribute("data-index")),
          group: m.getAttribute("data-group"),
          flagged: m.getAttribute("data-flagged") === "true",
          fill: getComputedStyle(m.querySelector("circle, path")).fill,
          box: rectOf(m),
        }));
        info.lanes = el.querySelectorAll("[data-lane]").length;
        info.marker_overlaps = intersections(info.markers.map((m) => m.box));
        const labels = [...el.querySelectorAll(".timeline-label")].map(rectOf);
        info.label_marker_overlaps = crossing(labels, info.markers.map((m) => m.box));
        info.texts_overlapping = intersections([...el.querySelectorAll("svg text")].map(rectOf));
      }
      if (kind === "waterfall") {
        info.bars_list = [...el.querySelectorAll(".recharts-bar-rectangle")].map((g) => {
          const shape = g.querySelector("path, rect") || g;
          const r = shape.getBoundingClientRect();
          return { h: r.height, top: r.top, fill: getComputedStyle(shape).fill };
        });
      }
      if (kind === "swimlane") {
        const steps = [...el.querySelectorAll(".swimlane-step")];
        info.steps = steps.map((s) => ({
          session: s.getAttribute("data-session"),
          refused: s.getAttribute("data-refused") === "true",
          alert: s.getAttribute("data-alert") === "true",
          box: rectOf(s),
        }));
        info.lanes = el.querySelectorAll("[data-lane]").length;
        info.texts_overlapping = overlaps([...el.querySelectorAll("svg text")].map(rectOf));
      }
      if (kind === "distribution") {
        info.scale = el.getAttribute("data-scale");
        info.dots_list = [...el.querySelectorAll(".dist-dot")].map((c) => ({
          key: c.getAttribute("data-point"),
          group: c.getAttribute("data-group"),
          value: Number(c.getAttribute("data-value")),
          fill: getComputedStyle(c).fill,
          box: rectOf(c),
        }));
        info.dot_overlaps = intersections(info.dots_list.map((d) => d.box));
        info.boxes = [...el.querySelectorAll(".dist-box")].map((b) => ({
          group: b.getAttribute("data-box"),
          fill: getComputedStyle(b).fill,
          stroke: getComputedStyle(b).stroke,
          box: rectOf(b),
        }));
        info.medians = [...el.querySelectorAll(".dist-median")].map((m) => ({ group: m.getAttribute("data-median"), box: rectOf(m) }));
        info.lanes_list = [...el.querySelectorAll("[data-lane]")].map((l) => l.getAttribute("data-lane"));
        info.ticks = [...el.querySelectorAll("[data-tick]")].map((t) => ({ value: Number(t.getAttribute("data-tick")), box: rectOf(t.querySelector("text")) }));
        info.texts_overlapping = intersections([...el.querySelectorAll("svg text")].map(rectOf));
      }
      if (kind === "runwaterfall") {
        info.segments = [...el.querySelectorAll(".runwf-bar")].map((b) => ({
          name: b.getAttribute("data-bar"),
          seconds: Number(b.getAttribute("data-seconds")),
          offset: Number(b.getAttribute("data-offset")),
          floored: b.getAttribute("data-floored") === "true",
          fill: getComputedStyle(b).fill,
          box: rectOf(b),
        }));
        info.rows = [...el.querySelectorAll("[data-interval]")].map((g) => g.getAttribute("data-interval"));
        info.texts_overlapping = intersections([...el.querySelectorAll("svg text")].map(rectOf));
      }
      if (kind === "heatmap") {
        info.cells = [...el.querySelectorAll(".heat-cell")].map((c) => ({
          value: Number(c.getAttribute("data-value")),
          level: Number(c.getAttribute("data-heat")),
          bg: getComputedStyle(c).backgroundColor,
          fg: getComputedStyle(c).color,
        }));
      }
      return info;
    });

  const colors = () => {
    const pick = (selector, prop) => {
      const el = document.querySelector(selector);
      return el ? getComputedStyle(el)[prop] : null;
    };
    return {
      body_bg: pick("body", "backgroundColor"),
      body_color: pick("body", "color"),
      table_header_bg: pick(".table thead th", "backgroundColor"),
      table_cell_bg: pick(".table tbody td", "backgroundColor"),
      card_bg: pick(".card", "backgroundColor"),
      bar_fill: pick(".recharts-bar-rectangle path, .recharts-bar-rectangle rect", "fill"),
      axis_text: pick(".recharts-cartesian-axis-tick-value", "fill"),
      grid_line: pick(".recharts-cartesian-grid line", "stroke"),
      badge_bg: pick(".badge", "backgroundColor"),
      badge_color: pick(".badge", "color"),
      chip_bg: pick(".chip", "backgroundColor"),
      metric_bg: pick(".metric", "backgroundColor"),
      theme_attr: document.documentElement.getAttribute("data-theme"),
      stored: window.localStorage.getItem("pathtrace.theme"),
    };
  };

  const rowsOf = (id) =>
    [...document.querySelectorAll(`[data-table="${id}"] tbody tr[data-row]`)].map((tr) =>
      Object.fromEntries([...tr.querySelectorAll("td[data-col]")].map((td) => [td.getAttribute("data-col"), td.innerText.trim()])),
    );

  const tableInfo = (id) => {
    const wrap = document.querySelector(`[data-table="${id}"]`);
    if (!wrap) return null;
    return {
      total: Number(wrap.getAttribute("data-total")),
      filtered: Number(wrap.getAttribute("data-filtered")),
      shown: Number(wrap.getAttribute("data-shown")),
      rows: wrap.querySelectorAll("tbody tr[data-row]").length,
      headers: [...wrap.querySelectorAll("thead tr:first-child th")].map((th) => th.getAttribute("data-col")),
      sticky: getComputedStyle(wrap.querySelector("thead th")).position,
    };
  };

  const pageFacts = () => ({
    h1: (document.querySelector("main h1") || {}).textContent || null,
    loading: document.querySelectorAll("[data-loading]").length,
    errors: [...document.querySelectorAll("[data-error]")].map((e) => e.textContent.slice(0, 120)),
    empty: [...document.querySelectorAll("[data-empty]")].map((e) => (e.querySelector("h3") || e).textContent.slice(0, 80)),
    scroll_overflow_x: document.documentElement.scrollWidth - window.innerWidth,
    nav: [...document.querySelectorAll("[data-nav]")].map((a) => a.getAttribute("data-nav")),
    theme: document.documentElement.getAttribute("data-theme"),
    images: document.querySelectorAll("img").length,
    img_src_x: document.querySelectorAll('img[src="x"]').length,
    pwn: typeof window.__pwn,
  });


  // A screen point where a click lands on the given node or edge: found by hit-testing, so what is covered by the
  // minimap, the controls or another element is not offered. The stage is scrolled into view first.
  const pointOf = (graphId, kind, id) => {
    const stage = document.querySelector(`[data-graph-id="${graphId}"]`);
    if (!stage) return null;
    stage.scrollIntoView({ block: "center" });
    const sr = stage.getBoundingClientRect();
    const inside = (x, y) => x > sr.left + 4 && x < sr.right - 4 && y > sr.top + 4 && y < sr.bottom - 4;
    if (kind === "node") {
      const el = [...stage.querySelectorAll(".react-flow__node")].find((n) => n.getAttribute("data-id") === id);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      const x = r.left + r.width / 2;
      const y = r.top + r.height / 2;
      const hit = document.elementFromPoint(x, y);
      return inside(x, y) && hit && hit.closest(".react-flow__node") === el ? { x, y } : null;
    }
    const wrap = [...stage.querySelectorAll(".react-flow__edge")].find((n) => n.getAttribute("data-id") === id);
    const path = wrap && wrap.querySelector(".pt-edge-hit");
    if (!path) return null;
    const ctm = path.getScreenCTM();
    const total = path.getTotalLength();
    for (const t of [0.5, 0.3, 0.7, 0.15, 0.85, 0.4, 0.6, 0.25, 0.75]) {
      const p = path.getPointAtLength(total * t);
      const x = ctm.a * p.x + ctm.c * p.y + ctm.e;
      const y = ctm.b * p.x + ctm.d * p.y + ctm.f;
      const hit = document.elementFromPoint(x, y);
      if (inside(x, y) && hit && hit.closest(".react-flow__edge") === wrap) return { x, y };
    }
    return null;
  };
  // An empty spot on the pane (no node, edge, label, control or minimap), to drag from.
  const panePoint = (graphId) => {
    const stage = document.querySelector(`[data-graph-id="${graphId}"]`);
    stage.scrollIntoView({ block: "center" });
    const sr = stage.getBoundingClientRect();
    for (let fy = 0.2; fy < 0.85; fy += 0.08) {
      for (let fx = 0.15; fx < 0.9; fx += 0.07) {
        const x = sr.left + sr.width * fx;
        const y = sr.top + sr.height * fy;
        const hit = document.elementFromPoint(x, y);
        if (hit && hit.classList.contains("react-flow__pane")) return { x, y };
      }
    }
    return null;
  };
  const viewport = (graphId) => {
    const stage = document.querySelector(`[data-graph-id="${graphId}"]`);
    const vp = stage && stage.querySelector(".react-flow__viewport");
    const m = vp ? /matrix\(([^)]+)\)/.exec(getComputedStyle(vp).transform || "") : null;
    if (!m) return null;
    const p = m[1].split(",").map(Number);
    return { scale: p[0], x: p[4], y: p[5] };
  };
  // The MITRE matrix: every technique cell with its state, evidence markers and computed colours.
  const matrix = () => {
    const root = document.querySelector("[data-matrix]");
    if (!root) return null;
    const cells = [...root.querySelectorAll("[data-technique-cell]")].map((c) => {
      const cs = getComputedStyle(c);
      return {
        id: c.getAttribute("data-technique-cell"),
        tactic: c.getAttribute("data-tactic"),
        state: c.getAttribute("data-state"),
        covered: c.getAttribute("data-covered") === "true",
        assumption_only: c.getAttribute("data-assumption-only") === "true",
        in_iaas: c.getAttribute("data-in-iaas") === "true",
        sources: c.getAttribute("data-sources"),
        marks: [...c.querySelectorAll(".mx-mark")].map((m) => m.getAttribute("data-source")),
        dim: c.getAttribute("data-dim") === "true",
        child: c.classList.contains("mx-child"),
        bg: cs.backgroundColor,
        border: cs.borderTopColor,
        border_style: cs.borderTopStyle,
        color: cs.color,
        box: rectOf(c),
      };
    });
    const columns = [...root.querySelectorAll("[data-tactic-column]")].map((col) => {
      const bar = col.querySelector("[data-coverage-bar]");
      const fill = bar && bar.querySelector(".mx-bar-fill");
      return {
        tactic: col.getAttribute("data-tactic-column"),
        cells: col.querySelectorAll("[data-technique-cell]").length,
        percent: bar ? Number(bar.getAttribute("data-percent")) : null,
        bar_width: bar ? bar.getBoundingClientRect().width : null,
        fill_width: fill ? fill.getBoundingClientRect().width : null,
        cover_text: (col.querySelector("[data-coverage]") || {}).textContent || null,
        head_bg: getComputedStyle(col.querySelector(".mx-head")).backgroundColor,
      };
    });
    return { cells, columns, note: (root.querySelector("[data-note=\"empty-tactics\"]") || {}).textContent || null, columns_attr: Number(root.getAttribute("data-columns")) };
  };
  const graphs = () => [...document.querySelectorAll('[data-chart="graph"]')].map(graphInfo);
  return { text, charts, colors, rowsOf, tableInfo, pageFacts, parseColor, ratio, graphs, graphInfo, pointOf, panePoint, viewport, matrix };
})();
