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
      const sample = `${label(el)} "${(el.value !== undefined && el.tagName !== "BUTTON" ? el.value : el.textContent || "").trim().slice(0, 28)}"`;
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

  return { text, charts, colors, rowsOf, tableInfo, pageFacts, parseColor, ratio };
})();
