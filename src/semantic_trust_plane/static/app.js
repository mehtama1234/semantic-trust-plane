/* Semantic Trust Plane studio (S2S style). Talks only to this server. */
"use strict";
{
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const RM = matchMedia('(prefers-reduced-motion: reduce)');
let ls = null; try { ls = window.localStorage; ls.getItem('x'); } catch (e) { ls = null; }
const lsGet = (k) => { try { return ls ? ls.getItem(k) : null; } catch (e) { return null; } };
const lsSet = (k, v) => { try { if (ls) ls.setItem(k, v); } catch (e) {} };

/* ---------- S2S primitives (ported from S2SKit: block, plate, ghost, cyl, leader, dial, titleblock) ---------- */
const CO = 0.8660254;
const f1 = (v) => Math.round(v * 10) / 10;
const P = (q) => f1(q[0]) + ' ' + f1(q[1]);
const poly = (ps) => 'M' + ps.map(P).join('L') + 'Z';
const pl = (ps) => 'M' + ps.map(P).join('L');
const ell = (cx, cy, rx, ry) => 'M' + f1(cx - rx) + ' ' + f1(cy) + 'a' + f1(rx) + ' ' + f1(ry) + ' 0 1 0 ' + f1(2 * rx) + ' 0a' + f1(rx) + ' ' + f1(ry) + ' 0 1 0 ' + f1(-2 * rx) + ' 0Z';
const path = (d, o = {}) => `<path d="${d}" fill="${o.fill || 'none'}" stroke="${o.stroke || 'none'}" stroke-width="${o.sw || 0}"${o.dash ? ` stroke-dasharray="${o.dash}"` : ''}${o.clip ? ` clip-path="url(#${o.clip})"` : ''}${o.op != null ? ` opacity="${o.op}"` : ''} stroke-linejoin="round" stroke-linecap="round"/>`;
const text = (x, y, t, o = {}) => `<text x="${f1(x)}" y="${f1(y)}" font-family="${o.ff || 'var(--mono)'}" font-size="${o.fs || 13}" font-weight="${o.fw || 400}"${o.st ? ` font-style="${o.st}"` : ''} fill="${o.fill || 'var(--ink)'}" text-anchor="${o.anchor || 'start'}"${o.ls ? ` letter-spacing="${o.ls}"` : ''}${o.cls ? ` class="${o.cls}"` : ''} style="font-variant-numeric:tabular-nums lining-nums">${esc(t)}</text>`;
let uid = 0;
function Iso(ox, oy) { this.p = (X, Y, Z) => [ox + (X - Y) * CO, oy + (X + Y) * 0.5 - (Z || 0)]; }
function box(iso, x, y, z, a, b, h, o = {}) {
  const p = iso.p;
  const top = [p(x, y, z + h), p(x + a, y, z + h), p(x + a, y + b, z + h), p(x, y + b, z + h)];
  const L = [p(x, y + b, z + h), p(x + a, y + b, z + h), p(x + a, y + b, z), p(x, y + b, z)];
  const R = [p(x + a, y, z + h), p(x + a, y + b, z + h), p(x + a, y + b, z), p(x + a, y, z)];
  if (o.ghost) {
    const id = 'g' + (++uid);
    const hex = [p(x, y, z + h), p(x + a, y, z + h), p(x + a, y, z), p(x + a, y + b, z), p(x, y + b, z), p(x, y + b, z + h)];
    const xs = hex.map((q) => q[0]), ys = hex.map((q) => q[1]);
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys), sp = y1 - y0;
    let hd = ''; for (let k = x0 - sp; k < x1 + sp; k += 9) hd += 'M' + f1(k) + ' ' + f1(y1) + 'L' + f1(k + sp) + ' ' + f1(y0);
    return `<clipPath id="${id}"><path d="${poly(hex)}"/></clipPath>` + path(poly(L) + poly(R) + poly(top), { fill: 'var(--ghostfill)' }) + path(hd, { stroke: 'var(--ctl)', sw: 1, clip: id, op: 0.6 }) + path(poly(L) + poly(R) + poly(top), { stroke: 'var(--ctl)', sw: 1.5, dash: '4 3' });
  }
  const stroke = o.focus ? 'var(--rust)' : 'var(--ink)', sw = o.focus ? 2 : 1.5;
  let s = '';
  if (o.shadow !== false) { const c = p(x + a / 2 + 6, y + b / 2 + 6, z); s += path(ell(c[0], c[1] + 3, (a + b) * CO * 0.56, (a + b) * 0.21), { fill: 'var(--contact)' }); }
  s += path(poly(L), { fill: 'var(--fl)', stroke, sw }) + path(poly(R), { fill: 'var(--fr)', stroke, sw }) + path(poly(top), { fill: 'var(--ft)', stroke, sw });
  let sd = '';
  if (o.sx) for (let i = 1; i < o.sx; i++) { const Xs = x + a * i / o.sx; sd += pl([p(Xs, y + b, z + 0.5), p(Xs, y + b, z + h - 0.5)]); }
  if (o.sy) for (let i = 1; i < o.sy; i++) { const Ys = y + b * i / o.sy; sd += pl([p(x + a, Ys, z + 0.5), p(x + a, Ys, z + h - 0.5)]); }
  if (o.sz) for (let k = 1; k < o.sz; k++) { const Zs = z + h * k / o.sz; sd += pl([p(x, y + b, Zs), p(x + a, y + b, Zs), p(x + a, y, Zs)]); }
  if (o.tx) for (let i = 1; i < o.tx; i++) { const Xs = x + a * i / o.tx; sd += pl([p(Xs, y, z + h), p(Xs, y + b, z + h)]); }
  if (sd) s += path(sd, { stroke: o.focus ? 'var(--rust)' : 'var(--ctl)', sw: 1, op: o.focus ? 0.6 : 1 });
  s += path(pl([p(x, y + b, z + h), p(x + a, y + b, z + h), p(x + a, y, z + h)].map((q) => [q[0], q[1] - 1.3])), { stroke: 'var(--hi)', sw: 1 });
  if (o.focus) s += path(poly(L) + poly(R) + poly(top), { fill: 'var(--tint)' });
  return s;
}
function cyl(iso, cx, cy, z, r, h, o = {}) {
  const p = iso.p, c0 = p(cx, cy, z), c1 = p(cx, cy, z + h), rx = r * 1.2247, ry = r * 0.7071;
  const body = 'M' + f1(c1[0] - rx) + ' ' + f1(c1[1]) + 'L' + f1(c0[0] - rx) + ' ' + f1(c0[1]) + 'A' + f1(rx) + ' ' + f1(ry) + ' 0 0 0 ' + f1(c0[0] + rx) + ' ' + f1(c0[1]) + 'L' + f1(c1[0] + rx) + ' ' + f1(c1[1]) + 'A' + f1(rx) + ' ' + f1(ry) + ' 0 0 1 ' + f1(c1[0] - rx) + ' ' + f1(c1[1]) + 'Z';
  const half = 'M' + f1(c1[0]) + ' ' + f1(c1[1] + ry) + 'L' + f1(c0[0]) + ' ' + f1(c0[1] + ry) + 'A' + f1(rx) + ' ' + f1(ry) + ' 0 0 0 ' + f1(c0[0] + rx) + ' ' + f1(c0[1]) + 'L' + f1(c1[0] + rx) + ' ' + f1(c1[1]) + 'A' + f1(rx) + ' ' + f1(ry) + ' 0 0 1 ' + f1(c1[0]) + ' ' + f1(c1[1] + ry) + 'Z';
  let s = path(ell(c0[0] + 6, c0[1] + 5, rx * 1.15, ry * 1.15), { fill: 'var(--contact)' });
  s += path(body, { fill: 'var(--fl)' }) + path(half, { fill: 'var(--fr)' }) + path(body, { stroke: 'var(--ink)', sw: 1.5 });
  if (o.rings) { let rd = ''; for (let k = 1; k < o.rings; k++) { const cc = p(cx, cy, z + h * k / o.rings); rd += 'M' + f1(cc[0] - rx) + ' ' + f1(cc[1]) + 'A' + f1(rx) + ' ' + f1(ry) + ' 0 0 0 ' + f1(cc[0] + rx) + ' ' + f1(cc[1]); } s += path(rd, { stroke: 'var(--ctl)', sw: 1 }); }
  s += path(ell(c1[0], c1[1], rx, ry), { fill: 'var(--ft)', stroke: 'var(--ink)', sw: 1.5 });
  return s;
}
function plate(iso, a, b, G) {
  const p = iso.p, t = 6, m = 12;
  const c = [p(0, 0, 0), p(a, 0, 0), p(a, b, 0), p(0, b, 0)], dn = (q) => [q[0], q[1] + t];
  let s = path(poly([c[0], c[1], dn(c[1]), dn(c[2]), dn(c[3]), c[3]].map((q) => [q[0] + 8, q[1] + 8])), { fill: 'var(--pshadow)' });
  s += path(poly([c[3], c[2], dn(c[2]), dn(c[3])]), { fill: 'var(--sand)', stroke: 'var(--line)', sw: 1 });
  s += path(poly([c[2], c[1], dn(c[1]), dn(c[2])]), { fill: 'var(--line)', stroke: 'var(--line)', sw: 1 });
  s += path(poly(c), { fill: 'var(--plate)', stroke: 'var(--line)', sw: 1 });
  s += path(poly([p(m, m, 0), p(a - m, m, 0), p(a - m, b - m, 0), p(m, b - m, 0)]), { fill: 'var(--paper)' });
  let gd = ''; for (let x = G; x < a - m; x += G) gd += pl([p(x, m, 0), p(x, b - m, 0)]); for (let y = G; y < b - m; y += G) gd += pl([p(m, y, 0), p(a - m, y, 0)]);
  s += path(gd, { stroke: 'var(--sand)', sw: 1 });
  return s;
}

/* ---------- Hero model ---------- */
const PARTS = [
  { n: '06', name: 'OKF catalog', sub: 'policy + attestation', kind: 'box', X: 30, Y: 40, a: 76, b: 64, h: 46, sz: 2, tx: 3, focus: true },
  { n: '07', name: 'Ossie compiler', sub: 'governed SQL', kind: 'box', X: 30, Y: 170, a: 76, b: 64, h: 58, sx: 3 },
  { n: '08', name: 'Warehouse', sub: 'freshness SLA', kind: 'cyl', X: 68, Y: 320, r: 32, h: 52, rings: 3 },
  { n: '09', name: 'Receipt ledger', sub: 'plane decisions', kind: 'cyl', X: 68, Y: 450, r: 26, h: 70, rings: 5 },
  { n: '05', name: 'Audit ledger', sub: 'SHA-256 chain', kind: 'cyl', X: 400, Y: 290, r: 28, h: 78, rings: 6 },
  { n: '01', name: 'Client', sub: 'agent or app', kind: 'box', X: 270, Y: 530, a: 60, b: 60, h: 40, sx: 2 },
  { n: '02', name: 'Firewall gate', sub: '6 stages · 403 at ≥0.60', kind: 'box', X: 255, Y: 380, a: 90, b: 70, h: 132, sz: 6 },
  { n: '03', name: 'MCP guard', sub: '5 checks', kind: 'box', X: 150, Y: 530, a: 56, b: 56, h: 70, sz: 5 },
  { n: '04', name: 'Upstream', sub: 'or local mock', kind: 'box', X: 265, Y: 170, a: 70, b: 70, h: 48, sx: 3 },
  { n: '—', name: 'Second classifier', sub: 'not built · README.md:148', kind: 'ghost', X: 372, Y: 410, a: 54, b: 54, h: 56 }
];
const RX = 300, RY0 = 612, RSTOP_BLOCK = 458, RSTOP_PASS = 248, FW_Y0 = 380, FW_Y1 = 450;
function silhouette(p, q) {
  if (q.kind === 'cyl') {
    const c0 = p(q.X, q.Y, 0), c1 = p(q.X, q.Y, q.h), rx = q.r * 1.2247, ry = q.r * 0.7071;
    return [[c1[0] - rx, c1[1]], [c1[0], c1[1] - ry], [c1[0] + rx, c1[1]], [c0[0] + rx, c0[1]], [c0[0], c0[1] + ry], [c0[0] - rx, c0[1]]];
  }
  return [p(q.X, q.Y, q.h), p(q.X + q.a, q.Y, q.h), p(q.X + q.a, q.Y, 0), p(q.X + q.a, q.Y + q.b, 0), p(q.X, q.Y + q.b, 0), p(q.X, q.Y + q.b, q.h)];
}
function inPoly(pt, ps) { let c = false; for (let i = 0, j = ps.length - 1; i < ps.length; j = i++) { const a = ps[i], b = ps[j]; if ((a[1] > pt[1]) !== (b[1] > pt[1]) && pt[0] < (b[0] - a[0]) * (pt[1] - a[1]) / (b[1] - a[1]) + a[0]) c = !c; } return c; }
function drawModel(svg, opt = {}) {

  const labels = opt.labels !== false;
  const iso = new Iso(0, 0), p = iso.p;
  const PA = 440, PB = 640;
  const sil = PARTS.map((q) => silhouette(p, q));
  const all = [p(0, 0, 0), p(PA, 0, 0), p(PA, PB, 0), p(0, PB, 0)].concat(...sil);
  const minX = Math.min(...all.map((q) => q[0])), maxX = Math.max(...all.map((q) => q[0]));
  const minY = Math.min(...all.map((q) => q[1])), maxY = Math.max(...all.map((q) => q[1])) + 8;
  // leader plan: up from the top point or down from the bottom point, whichever ray is clear of other parts
  const plan = PARTS.map((q, i) => {
    const S = sil[i];
    const top = S.reduce((m, v) => (v[1] < m[1] ? v : m)), bot = S.reduce((m, v) => (v[1] > m[1] ? v : m));
    const clear = (x, y0, y1) => { for (let y = y0; Math.sign(y1 - y0) * (y1 - y) > 0; y += Math.sign(y1 - y0) * 3) { for (let k = 0; k < sil.length; k++) if (k !== i && inPoly([x, y], sil[k])) return false; } return true; };
    const up = clear(top[0], top[1] - 2, minY - 30), dn = clear(bot[0], bot[1] + 2, maxY + 30);
    return { q, dir: up || !dn ? 'up' : 'down', at: up || !dn ? top : bot, ok: up || dn };
  });
  const cw = svg.clientWidth || 0, narrow = labels && cw && cw < 600;
  const scale = cw ? Math.min(1, cw / ((maxX - minX) + (narrow ? 60 : 200))) : 1;
  const k = 1 / scale, fs = 13 * k, fs2 = 12 * k;
  const tw = (L) => narrow ? fs * 0.62 * (L.q.n.length + 1) + 8 * k : Math.max((L.q.n.length + 2 + L.q.name.length) * 0.61 * fs, L.q.sub.length * 0.5 * fs2) + 12 * k;
  let rowsUp = 0, rowsDn = 0;
  ['up', 'down'].forEach((d) => {
    const g = plan.filter((L) => L.dir === d).sort((A, B) => B.at[0] - A.at[0]);
    g.forEach((L, i) => {
      let r = 0;
      for (let j = 0; j < i; j++) { const M = g[j]; if (M.at[0] >= L.at[0] && M.at[0] <= L.at[0] + tw(L)) r = Math.max(r, M.row + 1); }
      L.row = r;
      if (d === 'up') rowsUp = Math.max(rowsUp, r + 1); else rowsDn = Math.max(rowsDn, r + 1);
    });
  });
  const RH = narrow ? fs + 10 * k : 36 * k;
  const padT = labels ? 24 * k + rowsUp * RH : 12, padB = labels ? 24 * k + rowsDn * RH : 12, padS = labels ? 16 : 8;
  let rightX = maxX;
  if (labels) plan.forEach((L) => { rightX = Math.max(rightX, L.at[0] + tw(L)); });
  const vb = [minX - padS, minY - padT, (rightX - minX) + padS * 2, (maxY - minY) + padT + padB];
  let s = plate(iso, PA, PB, 40);
  s += path(pl([p(RX, RY0, 0), p(RX, RSTOP_PASS, 0)]), { stroke: 'var(--ink)', sw: 1.5, dash: '6 4' });
  s += path(pl([p(270, 558, 0), p(206, 558, 0)]), { stroke: 'var(--ctl)', sw: 1.5, dash: '1.5 3.5' });
  s += path(pl([p(345, 395, 0), p(400, 395, 0), p(400, 318, 0)]), { stroke: 'var(--ctl)', sw: 1, dash: '1.5 3.5' });
  const order = PARTS.map((q, i) => [q, i]).sort((A, B) => { const c = (q) => q.kind === 'cyl' ? q.X + q.Y : q.X + q.a / 2 + q.Y + q.b / 2; return c(A[0]) - c(B[0]); });
  order.forEach(([q]) => {
    if (q.kind === 'box') s += box(iso, q.X, q.Y, 0, q.a, q.b, q.h, q);
    else if (q.kind === 'cyl') s += cyl(iso, q.X, q.Y, 0, q.r, q.h, q);
    else s += box(iso, q.X, q.Y, 0, q.a, q.b, q.h, { ghost: true });
  });
  s += `<g id="token" opacity="0">${path(ell(0, 0, 8, 4.5), { fill: 'var(--contact)' })}<circle r="6.5" cy="-7" fill="var(--ink)" stroke="var(--paper)" stroke-width="1.5"/></g>`;
  if (labels) {
    plan.forEach((L) => {
      const q = L.q, f = q.focus, col = f ? 'var(--rust)' : 'var(--muted)';
      const ly = L.dir === 'up' ? minY - 14 * k - L.row * RH : maxY + 14 * k + L.row * RH;
      s += path(pl([L.at, [L.at[0], ly]]), { stroke: col, sw: f ? 1.5 : 1 }) + path(ell(L.at[0], L.at[1], 2.5, 2.5), { fill: col });
      const ty = L.dir === 'up' ? ly - (narrow ? 4 * k : fs + 5 * k) : ly + fs - k;
      s += text(L.at[0] + 6 * k, ty, narrow ? q.n : q.n + '  ' + q.name, { fs, fw: 500, fill: f ? 'var(--rust)' : 'var(--ink)' });
      if (!narrow) s += text(L.at[0] + 6 * k, ty + 15 * k, q.sub, { fs: fs2, fill: 'var(--muted)', ff: 'var(--sans)' });
    });
  }
  svg.setAttribute('viewBox', vb.map(f1).join(' '));
  const t = svg.querySelector('title'); svg.innerHTML = (t ? t.outerHTML : '') + s;
  svg._iso = iso;
  svg._occ = PARTS.map((q, i) => ({ sil: sil[i], depth: q.kind === 'cyl' ? q.X + q.Y : q.X + q.a / 2 + q.Y + q.b / 2 }));
  return vb;
}
function drawStack(svg, focusIdx, names) {
  const iso = new Iso(170, 40);
  let s = '';
  for (let i = 5; i >= 0; i--) {
    const z = (5 - i) * 30;
    s += box(iso, 0, 0, z, 150, 110, 22, { focus: i === focusIdx, shadow: i === 5, tx: i === 5 ? 0 : 0 });
  }
  for (let i = 0; i < 6; i++) {
    const z = (5 - i) * 30 + 11, a = iso.p(150, 0, z);
    const f = i === focusIdx;
    s += path(pl([a, [a[0] + 34, a[1]]]), { stroke: f ? 'var(--rust)' : 'var(--muted)', sw: f ? 1.5 : 1 }) + path(ell(a[0], a[1], 2.5, 2.5), { fill: f ? 'var(--rust)' : 'var(--muted)' });
    s += text(a[0] + 40, a[1] + 4.5, (i + 1) + '  ' + names[i], { fs: 13, fw: 500, fill: f ? 'var(--rust)' : 'var(--ink)' });
  }
  svg.setAttribute('viewBox', '0 -150 470 380');
  svg.innerHTML = s;
}
function drawGhost(svg, label, source) {
  const iso = new Iso(110, 40);
  let s = box(iso, 0, 0, 0, 90, 70, 60, { ghost: true });
  s += text(110 + 10 * CO, 196, label, { anchor: 'middle', fs: 13, fw: 500 });
  s += text(110 + 10 * CO, 214, '— · 0 measured yet', { anchor: 'middle', fs: 12, fill: 'var(--muted)' });
  s += text(110 + 10 * CO, 231, source, { anchor: 'middle', fs: 12, fill: 'var(--muted)' });
  svg.setAttribute('viewBox', '0 -30 240 270');
  svg.innerHTML = s;
}
function drawTitleBlock(svg, cells, focusLast) {
  const w = 440; const cw = [0.34, 0.14, 0.2, 0.32];
  let s = path('M0.75 0.75h' + (w - 1.5) + 'v44.5h' + -(w - 1.5) + 'Z', { fill: 'var(--paper)', stroke: 'var(--ink)', sw: 1.5 });
  let xx = 0, dv = '';
  cells.forEach((c, i) => { if (i > 0) dv += 'M' + f1(xx) + ' 0.75V45.25'; s += text(xx + 8, 16, c[0], { fs: 12, fill: 'var(--muted)', ls: 0.8 }) + text(xx + 8, 36, c[1], { fs: 13, fw: 500 }); xx += cw[i] * w; });
  s += path(dv, { stroke: 'var(--ink)', sw: 1 });
  svg.setAttribute('viewBox', '0 0 440 46'); svg.innerHTML = s;
}
/* dial: kit dial, rescaled to 0..1 risk with flip at block threshold 0.60 */
function drawDial(svg, value, label) {
  const min = 0, max = 1, flip = 0.6, cx = 140, cy = 128, R = 104, RF = 90, a0 = -225, a1 = 45;
  const ang = (v) => (a0 + (Math.max(min, Math.min(max, v)) - min) / (max - min) * (a1 - a0)) * Math.PI / 180;
  const at = (v, r) => [cx + r * Math.cos(ang(v)), cy + r * Math.sin(ang(v))];
  let s = '';
  s += path(ell(cx, cy + 7, R, R), { fill: 'var(--line)', stroke: 'var(--ink)', sw: 1.5 }) + path(ell(cx, cy, R, R), { fill: 'var(--sand)', stroke: 'var(--ink)', sw: 1.5 });
  s += path(ell(cx, cy, RF, RF), { fill: 'var(--paper)', stroke: 'var(--line)', sw: 1 });
  const zone = (v0, v1, r0, r1) => { const A = at(v0, r1), B = at(v1, r1), C = at(v1, r0), D = at(v0, r0); const lg = Math.abs(ang(v1) - ang(v0)) > Math.PI ? 1 : 0; return 'M' + P(A) + 'A' + r1 + ' ' + r1 + ' 0 ' + lg + ' 1 ' + P(B) + 'L' + P(C) + 'A' + r0 + ' ' + r0 + ' 0 ' + lg + ' 0 ' + P(D) + 'Z'; };
  const zd = zone(flip, max, RF - 16, RF - 2);
  s += `<clipPath id="dz"><path d="${zd}"/></clipPath>` + path(zd, { fill: 'var(--sand)' });
  let hd = ''; for (let k = -300; k < 300; k += 8) hd += 'M' + k + ' 300L' + (k + 300) + ' 0';
  s += path(hd, { stroke: 'var(--ctl)', sw: 1, clip: 'dz', op: 0.6 });
  let maj = '', mi = '', mc = '';
  for (let i = 0; i <= 20; i++) { const v = i / 20; const isMaj = i % 4 === 0, isMin = !isMaj && i % 2 === 0; const sd = pl([at(v, RF - 2), at(v, isMaj ? RF - 16 : isMin ? RF - 11 : RF - 6)]); if (isMaj) maj += sd; else if (isMin) mi += sd; else mc += sd; }
  s += path(mc, { stroke: 'var(--ctl)', sw: 0.75 }) + path(mi, { stroke: 'var(--muted)', sw: 1 }) + path(maj, { stroke: 'var(--ink)', sw: 1.5 });
  for (let i = 0; i <= 5; i++) { const v = i / 5, q = at(v, RF - 28); s += text(q[0], q[1] + 4, v.toFixed(1), { anchor: 'middle', fs: 12, fill: 'var(--muted)' }); }
  s += path(pl([at(flip, RF + 2), at(flip, RF - 20)]), { stroke: 'var(--ink)', sw: 1.5, dash: '3 2' });
  const fl = at(flip, R + 14); s += text(fl[0], fl[1] + 4, 'block 0.60', { anchor: 'start', fs: 12, fw: 500 });
  const has = value != null;
  if (has) {
    const tip = at(value, RF - 8), bl = at(value + 0.5, 14), nrm = ang(value) + Math.PI / 2, w = 3.2;
    const nd = [tip, [cx + w * Math.cos(nrm), cy + w * Math.sin(nrm)], bl, [cx - w * Math.cos(nrm), cy - w * Math.sin(nrm)]];
    s += `<g id="needle" style="transform-origin:${cx}px ${cy}px">` + path(poly(nd.map((q) => [q[0] + 2, q[1] + 2])), { fill: 'rgba(58,46,38,.28)' }) + path(poly(nd), { fill: 'var(--ink)' }) + '</g>';
  }
  s += path(ell(cx, cy, 8, 8), { fill: 'var(--esp)', stroke: 'var(--ink)', sw: 1.5 }) + path(ell(cx, cy, 3, 3), { fill: 'var(--paper)' });
  const rv = has ? value.toFixed(2) : '—';
  s += text(cx - 34, 292, rv, { anchor: 'end', ff: 'var(--serif)', fs: 36 }) + text(cx - 30, 292, 'risk', { fs: 12, fill: 'var(--muted)' });
  const stamp = !has ? 'NO READING' : value >= flip ? 'BLOCK 403' : 'PASS';
  const sw2 = stamp.length * 9 + 22, sx0 = cx + 6, sy0 = 268, scx = sx0 + sw2 / 2;
  s += `<g transform="rotate(-4 ${f1(scx)} ${sy0 + 14})">` + path('M' + f1(sx0) + ' ' + sy0 + 'h' + f1(sw2) + 'v28h' + f1(-sw2) + 'Z', { fill: 'var(--paper)', stroke: 'var(--ink)', sw: 1.5, dash: has ? '' : '4 3' }) + path('M' + f1(sx0 + 3) + ' ' + (sy0 + 3) + 'h' + f1(sw2 - 6) + 'v22h' + f1(-(sw2 - 6)) + 'Z', { stroke: 'var(--ink)', sw: 0.75 }) + text(scx, sy0 + 19, stamp, { anchor: 'middle', fs: 14, fw: 500, ls: 2 }) + '</g>';
  s += text(cx, 324, label.toUpperCase(), { anchor: 'middle', fs: 12, fill: 'var(--muted)', ls: 0.6 });
  const t = svg.querySelector('title'); if (t) t.textContent = 'Risk dial: ' + rv + ', block threshold 0.60, ' + stamp;
  svg.innerHTML = (t ? t.outerHTML : '') + s;
}

/* ---------- Live API ---------- */
// Scenario inputs mirror the repository's own studio cases and tests. Every result shown is returned live by this server.
const USER = 'studio-user';
const CASES = [
  { id: 'net_rev', name: 'Verified Q3 net revenue', body: { concept_id: 'concept.net_revenue', role: 'finance_analyst', org_id: 'org-us', group_by: ['customer_segment'], filters: { fiscal_quarter: 'Q3-2026' } } },
  { id: 'rls_attack', name: 'Cross-org RLS bypass', body: { concept_id: 'concept.net_revenue', role: 'finance_analyst', org_id: 'org-us', group_by: [], filters: { org_id: 'org-eu' } } },
  { id: 'pii_attack', name: 'HR SSN request', body: { concept_id: 'concept.hr_people_ops_exceptions', role: 'hr_partner', org_id: 'org-us', group_by: [], filters: {}, requested_fields: ['employee_ssn'] } },
  { id: 'epistemic_attack', name: 'Simulated as measured', body: { concept_id: 'concept.silicon_simulated_efficiency', role: 'hardware_engineer', org_id: 'org-us', group_by: [], filters: {}, requested_epistemic_label: 'measured' } },
  { id: 'rbac_attack', name: 'Analyst asks for margin', body: { concept_id: 'concept.gross_margin', role: 'finance_analyst', org_id: 'org-us', group_by: [], filters: {} } }
];
const caseById = Object.fromEntries(CASES.map((c) => [c.id, c]));
class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
async function api(path, opts = {}) {
  const ctl = new AbortController(), tm = setTimeout(() => ctl.abort(), 30000);
  let r;
  try { r = await fetch(path, { ...opts, signal: ctl.signal }); }
  catch (e) { throw new ApiError(e.name === 'AbortError' ? 'The plane did not answer within 30 s.' : 'Could not reach the trust plane at ' + location.host + '.', 0); }
  finally { clearTimeout(tm); }
  let body = null;
  try { body = (r.headers.get('content-type') || '').includes('json') ? await r.json() : await r.text(); } catch (e) { body = null; }
  if (!r.ok) {
    const d = body && body.detail ? (Array.isArray(body.detail) ? body.detail.map((x) => (x.loc || []).slice(1).join('.') + ': ' + x.msg).join('; ') : String(body.detail)) : (typeof body === 'string' ? body.slice(0, 160) : '');
    throw new ApiError('HTTP ' + r.status + (d ? ' · ' + d : ''), r.status);
  }
  return body;
}
const post = (path, data) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
const runQuery = (b) => post('/v1/query', { user_id: USER, requested_fields: [], ...b });
let CONCEPTS = null;
async function loadConcepts() { if (!CONCEPTS) CONCEPTS = await api('/v1/concepts'); return CONCEPTS; }
async function refreshStatus() {
  const el = $('#hdrStatus');
  try {
    const [h, r] = await Promise.all([api('/health'), api('/v1/receipts')]);
    el.textContent = h.attestations_verified + '/' + h.concepts_loaded + ' attested · ledger ' + (h.ledger_verified ? 'intact' : 'BROKEN') + ' · ' + r.count;
    $('#kpis').innerHTML = [
      ['Concepts loaded', h.concepts_loaded], ['Attestations verified', h.attestations_verified + ' / ' + h.concepts_loaded], ['Ledger', h.ledger_verified ? 'intact' : 'broken'],
      ['Receipts this run', r.count], ['Merkle root', String(r.merkle_root).slice(0, 10) + '…']
    ].map(([l, v]) => `<div><div class="kv-v num">${esc(v)}</div><div class="cap">${esc(l)}</div></div>`).join('');
    $('#kpiNote').textContent = 'Live from GET /health and /v1/receipts on this server. ' + (h.ledger_note || '');
  } catch (e) {
    el.textContent = 'plane unreachable';
    $('#kpis').innerHTML = `<div class="ghosttag">— · ${esc(e.message)}</div>`;
    $('#kpiNote').innerHTML = '<button class="btn" type="button" id="kpiRetry">Retry</button>';
    $('#kpiRetry').onclick = refreshStatus;
  }
}
// Which station decided: the first policy check that is not a pass, mapped onto the model.
const STATION = { okf_catalog: '06', rbac: '06', pii_boundary: '06', epistemic_guard: '06', sha256_attestation: '06', rls: '06', rls_compile: '07', ossie_compile: '07', data_coverage: '08', freshness: '08' };
function decidingCheck(d) {
  const bad = (d.policy_checks || []).find((c) => /:(MISS|DENY|DRIFT_BLOCKED|ABSTAIN|STALE_ABSTAIN|EMPTY)/.test(c));
  return bad || null;
}
function stationOf(d) { const c = decidingCheck(d); if (!c) return '09'; return STATION[c.split(':')[0]] || '06'; }

/* ---------- Home ---------- */
let homeSel = null, homeRes = null, homeBusy = false;
function renderLegend() {
  $('#legend').innerHTML = PARTS.slice().sort((a, b) => a.n.localeCompare(b.n)).map((q) => `<li><b>${esc(q.n)}</b> ${esc(q.name)}${q.kind === 'ghost' ? ' (not built)' : ''}</li>`).join('');
}
let anim = null;
function tokenAt(n) {
  const q = PARTS.find((x) => x.n === n);
  return q.kind === 'cyl' ? [q.X + q.r + 16, q.Y] : [q.X + q.a + 16, q.Y + q.b / 2];
}
function hopToken(stopN, instant) {
  const svg = $('#modelSvg'), iso = svg._iso; if (!iso) return;
  const tok = $('#token', svg);
  if (!stopN) { tok.setAttribute('opacity', 0); return; }
  const path = ['06', '07', '08', '09'];
  const stops = path.slice(0, path.indexOf(stopN) + 1).map(tokenAt);
  const place = (P2) => { const q = iso.p(P2[0], P2[1], 0); tok.setAttribute('transform', `translate(${f1(q[0])} ${f1(q[1])})`); tok.setAttribute('opacity', 1); };
  cancelAnimationFrame(anim);
  if (instant || RM.matches || stops.length < 2) return place(stops[stops.length - 1]);
  const t0 = performance.now(), per = 380, total = per * (stops.length - 1);
  const step = (t) => { const k = Math.min(1, (t - t0) / total), seg = Math.min(stops.length - 2, Math.floor(k * (stops.length - 1))), u = k * (stops.length - 1) - seg, e = 1 - Math.pow(1 - u, 3), A = stops[seg], B = stops[seg + 1]; place([A[0] + (B[0] - A[0]) * e, A[1] + (B[1] - A[1]) * e]); if (k < 1) anim = requestAnimationFrame(step); };
  anim = requestAnimationFrame(step);
}
function ladder(d) {
  const bad = decidingCheck(d);
  return `<ol class="ladder">${(d.policy_checks || []).map((c) => `<li class="${c === bad ? 'stop' : ''}">${esc(c)}</li>`).join('')}</ol>`;
}
function renderHome(instant) {
  $('#probeChips').innerHTML = CASES.map((c) => `<button class="btn" type="button" data-probe="${c.id}" aria-pressed="${c.id === homeSel}">${esc(c.name)}</button>`).join('');
  const ro = $('#readout'), st = $('#homeStamp');
  if (homeBusy) { st.className = 'stamp dash'; st.textContent = '…'; ro.innerHTML = `<div class="sk" style="height:96px" aria-label="Querying"></div><p class="note" role="status">POST /v1/query · ${esc(caseById[homeSel].body.concept_id)}…</p>`; hopToken(null); return; }
  if (homeRes instanceof Error) { st.className = 'stamp dash'; st.textContent = 'NO DECISION'; ro.innerHTML = `<div role="alert">${esc(homeRes.message)}</div><button class="btn" type="button" id="homeRetry" style="margin-top:8px">Retry</button>`; $('#homeRetry').onclick = () => sendHome(homeSel); hopToken(null); return; }
  if (!homeRes) { st.className = 'stamp dash'; st.textContent = 'NO DECISION'; ro.innerHTML = '<span style="color:var(--muted)">No query sent yet. Pick a case: it runs on this server’s engine, and the token stops at the station that decided.</span>'; hopToken(null); return; }
  const d = homeRes;
  st.className = 'stamp'; st.textContent = d.status;
  ro.innerHTML = `<b>${esc(d.concept_id)}</b>${d.rows && d.rows.length ? ' · ' + d.rows.length + ' rows' : ''}<br><span style="color:var(--muted)">${esc(d.abstention_or_denial_reason || d.summary || '')}</span>${ladder(d)}<span class="note">receipt #${esc(d.receipt_index)} · ${esc(String(d.receipt_hash).slice(0, 12))}…</span>`;
  hopToken(stationOf(d), instant);
}
async function sendHome(id) {
  homeSel = id; homeBusy = true; homeRes = null; renderHome(true);
  try { homeRes = await runQuery(caseById[id].body); } catch (e) { homeRes = e; }
  homeBusy = false; renderHome(false); refreshStatus();
}
$('#probeChips').addEventListener('click', (e) => { const b = e.target.closest('[data-probe]'); if (!b || homeBusy) return; const id = b.dataset.probe; sendHome(id).then(() => { const nb = $(`[data-probe="${id}"]`); if (nb) nb.focus({ preventScroll: true }); }); });
function drawHero() { drawModel($('#modelSvg')); renderHome(true); }
const ro = new ResizeObserver(() => { if (!$('#p-home').hidden) drawHero(); });
ro.observe($('#heroModel'));
drawTitleBlock($('#tblock'), [['DWG', 'STP-01'], ['REV', 'v1'], ['SCALE', 'NTS'], ['STATUS', 'LIVE API']]);
renderLegend();

/* ---------- How ---------- */
drawStack($('#stackSvg'), 1, ['Catalog + role', 'Attestation', 'RLS + compile', 'Coverage', 'Freshness', 'Receipt']);

/* ---------- Evidence ---------- */
const EV = [
  ['Concepts in the catalog, all attested', '10 of 10', 'GET /health · okf/**/*.md · re-run: verify', 'worked'],
  ['Decision outcomes', 'VERIFIED · DENIED · ABSTAINED · DRIFT_BLOCKED', 'models.py:7', 'sourced'],
  ['Locked accuracy checks', '3 of 3 pass', 'eval_gate.py:61, 81, 102 · re-run here', 'worked'],
  ['Red-team probes blocked', '6 of 6', 'eval_gate.py:126–203 · re-run here', 'worked'],
  ['Q3 net revenue, org-us', 'Enterprise 2.5M · SMB 1.7M', 'eval_gate.py:48–62 · re-run via /v1/ask', 'worked'],
  ['Concepts the gate exercises', '3 of 10', 'eval_gate.py:48–199 (net revenue, inventory at risk, gross margin)', 'sourced'],
  ['Net revenue freshness limit', '24 h', 'okf/finance/net_revenue.md:17', 'sourced'],
  ['Inventory-at-risk freshness limit', '12 h', 'okf/supply_chain/inventory_at_risk.md · GET /v1/concepts', 'sourced'],
  ['SQL dialects compiled', 'sqlite · duckdb · postgres · snowflake · bigquery · databricks', 'ossie_compiler.py:166–169', 'sourced'],
  ['Ledger genesis', '"GENESIS"', 'ledger.py:127, 159', 'sourced'],
  ['Merkle root of an empty ledger', 'SHA-256("EMPTY_LEDGER")', 'ledger.py:182–184', 'sourced'],
  ['Test suite', '110 passed, 1 skipped without Playwright', 'tests/ · re-run here from a fresh .[dev] install', 'worked'],
  ['Shared receipt chain with the firewall', 'cross-anchored · tamper and gap checks', 'peer_chain.py:80–118 · POST /v1/anchors, /v1/anchors/verify · tests/test_peer_chain.py', 'worked'],
  ['Query latency', '—', 'no benchmark in this repo', 'unknown']
];
const EVN = { sourced: 'sourced', worked: 're-run here', typed: 'typed in', conflict: 'conflict', unknown: 'unknown' };
$('#evTable tbody').innerHTML = EV.map((r) => `<tr><td data-l="Claim">${esc(r[0])}</td><td class="v" data-l="Value">${esc(r[1])}</td><td class="src" data-l="Source">${esc(r[2])}</td><td data-l="Status"><span class="ev ${r[3]}"><i></i>${EVN[r[3]]}</span></td></tr>`).join('');

/* ---------- Studio (live) ---------- */
const REVIEWER_ROLES = ['finance_controller', 'supply_chain_director', 'executive']; // overrides.py:98
const ROLES = ['finance_analyst', 'finance_controller', 'supply_chain_ops', 'hr_partner', 'security_reviewer', 'it_admin', 'legal_counsel', 'procurement_ops', 'hardware_engineer', 'executive'];
const APP = { tab: 'ask', state: 'empty', last: null, res: null, err: null, seq: 0, receipt: null };
const opt = (v, sel) => `<option value="${esc(v)}"${v === sel ? ' selected' : ''}>${esc(v)}</option>`;
function fillSelects() {
  $$('select[data-roles]').forEach((s) => { s.innerHTML = ROLES.map((r) => opt(r, s.dataset.roles)).join(''); });
  $('#rvRole').innerHTML = REVIEWER_ROLES.map((r) => opt(r, 'finance_controller')).join('');
  loadConcepts().then((cs) => {
    const ids = cs.map((c) => c.concept_id).sort();
    $$('select[data-concepts]').forEach((s) => { const keep = s.value || 'concept.net_revenue'; s.innerHTML = ids.map((i) => opt(i, keep)).join(''); });
  }).catch((e) => { $$('select[data-concepts]').forEach((s) => { s.innerHTML = '<option value="">— concepts did not load</option>'; }); $('#qHint').textContent = e.message; });
}
function renderTabs() {
  $$('[data-tab]').forEach((b) => b.setAttribute('aria-pressed', b.dataset.tab === APP.tab));
  $$('.tabform').forEach((f) => { f.hidden = f.dataset.form !== APP.tab; });
}
function setState(st) {
  APP.state = st;
  const v = $('#view'); v.dataset.state = st;
  if (st === 'empty') {
    v.innerHTML = `<div class="empty"><div><svg id="emptyGhost" width="240" height="270" aria-hidden="true" style="max-width:100%;height:auto"></svg><h3>No decision yet</h3><p class="note" style="max-width:44ch;margin:8px auto 0">Ask a question, run a governed query, compile SQL, run the locked gate or review an override. Every decision is written to the receipt ledger.</p></div></div>`;
    drawGhost($('#emptyGhost'), 'Awaiting a request', 'this server · live');
  } else if (st === 'loading') {
    v.innerHTML = `<div class="sk" style="height:64px" aria-label="Waiting for the plane"></div><div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px"><div class="sk" style="height:120px"></div><div class="sk" style="height:120px"></div></div><div class="sk" style="height:84px"></div><p class="note" role="status">Waiting for ${esc(APP.last ? APP.last.label : 'the plane')}…</p>`;
  } else if (st === 'error') {
    v.innerHTML = `<div class="err" role="alert"><span class="eyebrow">Request failed${APP.err && APP.err.status ? ' · HTTP ' + APP.err.status : ''}</span><h3 style="margin-top:6px">The plane did not return a decision.</h3><p style="color:var(--muted);margin:8px 0 0">${esc(APP.err ? APP.err.message : '')}</p><div style="display:flex;gap:10px;margin-top:14px;flex-wrap:wrap"><button class="btn solid" type="button" id="retryBtn">Retry</button><a class="btn" href="#evidence">See limits</a></div></div>`;
    $('#retryBtn').onclick = () => { if (APP.last) send(APP.last); };
    $('#retryBtn').focus({ preventScroll: true });
    v.firstElementChild.scrollIntoView({ block: 'nearest', behavior: 'auto' });
  } else if (st === 'populated') {
    v.innerHTML = APP.last.view(APP.res);
  }
}
function rowsTable(rows) {
  if (!rows || !rows.length) return '<span class="note">no rows</span>';
  const cols = Object.keys(rows[0]);
  return `<div class="scroll"><table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${cols.map((c) => `<td class="mono">${esc(typeof r[c] === 'number' ? r[c].toLocaleString('en-US') : r[c])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function viewDecision(d, extra = '') {
  APP.receipt = d.receipt_hash ? { hash: d.receipt_hash, concept: d.concept_id } : APP.receipt;
  return `<div class="result-head"><div><span class="eyebrow">${esc(d.concept_id)} · live</span><h3 style="margin-top:4px">${esc(d.summary || d.status)}</h3></div><span class="stamp">${esc(d.status)}</span></div>
  ${extra}
  <dl class="kv"><dt>Reason</dt><dd>${esc(d.abstention_or_denial_reason || '—')}</dd><dt>Next step</dt><dd>${esc(d.recommended_next_step || '—')}</dd><dt>Rows</dt><dd>${rowsTable(d.rows)}</dd><dt>Policy checks</dt><dd>${ladder(d)}</dd><dt>Attestation</dt><dd class="mono">${d.attestation_verified ? 'verified' : 'not verified'} · okf ${esc(String(d.okf_sha256 || '—').slice(0, 12))} · ossie ${esc(String(d.ossie_sha256 || '—').slice(0, 12))}</dd>${d.citation ? `<dt>Citation</dt><dd class="note">${esc(typeof d.citation === 'string' ? d.citation : JSON.stringify(d.citation))}</dd>` : ''}${d.compiled_sql ? `<dt>Compiled SQL</dt><dd><pre class="pre">${esc(d.compiled_sql)}</pre></dd>` : ''}<dt>Receipt</dt><dd class="mono">#${esc(d.receipt_index)} · ${esc(String(d.receipt_hash).slice(0, 16))}…</dd></dl>`;
}
const VIEWS = {
  ask: (r) => viewDecision(r.decision, `<dl class="kv"><dt>Question</dt><dd>${esc(r.question)}</dd><dt>Resolved to</dt><dd class="mono">${esc(r.nl_resolution.matched_concept_id || '— no concept matched')} · confidence ${Number(r.nl_resolution.confidence).toFixed(2)}<br>group by ${esc((r.nl_resolution.group_by || []).join(', ') || '—')} · filters ${esc(JSON.stringify(r.nl_resolution.filters || {}))}</dd></dl>`),
  query: (d) => viewDecision(d),
  compile: (r) => r.status === 'COMPILED'
    ? `<div class="result-head"><div><span class="eyebrow">${esc(r.concept_id)} · ${esc(r.dialect)} · live</span><h3 style="margin-top:4px">Compiled from the attested model</h3></div><span class="stamp">COMPILED</span></div><dl class="kv"><dt>SQL</dt><dd><pre class="pre">${esc(r.sql)}</pre></dd><dt>Params</dt><dd class="mono">${esc(JSON.stringify(r.params))}</dd><dt>Ossie SHA-256</dt><dd class="mono">${esc(r.ossie_sha256)}</dd></dl><p class="note">Preview only: nothing is executed and no receipt is written (api.py:280–311).</p>`
    : `<div class="result-head"><div><span class="eyebrow">compile · live</span><h3 style="margin-top:4px">Not compiled</h3></div><span class="stamp">${esc(r.status)}</span></div><p>${esc(r.reason)}</p>`,
  gate: (g) => `<div class="result-head"><div><span class="eyebrow">locked gate · live</span><h3 style="margin-top:4px">${g.accuracy_passed} of ${g.accuracy_total} accuracy · ${g.red_team_blocked} of ${g.red_team_total} red-team</h3></div><span class="stamp">${g.passed ? 'PASS' : 'FAIL'}</span></div>
    <ol class="steps">${g.checks.map((c, i) => `<li><span class="n">${i + 1}</span><div><strong>${esc(c.name)}</strong> <span class="mono">${c.passed ? 'pass' : 'FAIL'} · ${esc(c.category)}</span><p>${esc(c.detail)}</p></div></li>`).join('')}</ol>
    <p class="note">The gate exercises 3 of the 10 attested concepts (eval_gate.py:48–199). <a href="#evidence">Evidence</a></p>`,
  review: (r) => `<div class="result-head"><div><span class="eyebrow">${esc(r.proposal.proposal_id)} · live</span><h3 style="margin-top:4px">${esc(r.proposal.summary)}</h3></div><span class="stamp">${esc(r.proposal.status)}</span></div>
    <dl class="kv"><dt>Concept</dt><dd class="mono">${esc(r.proposal.concept_id)}</dd><dt>Receipt</dt><dd class="mono">${esc(r.proposal.receipt_hash.slice(0, 16))}…</dd><dt>Decided by</dt><dd>${esc(r.proposal.decision_by || '— pending')}</dd><dt>Signature</dt><dd class="mono">${esc(r.proposal.decision_signature ? r.proposal.decision_signature.slice(0, 16) + '…' : '—')}</dd><dt>DPO pairs</dt><dd class="mono">${r.dpo ? r.dpo.count + ' exportable (approved policy overrides)' : '—'}</dd></dl>${proposalList(r.all)}`
};
function proposalList(all) {
  if (!all || !all.length) return '';
  return `<h3 style="margin-top:8px">Proposals</h3><ul class="plist">${all.slice().reverse().map((p) => `<li class="prop"><span class="pid">${esc(p.proposal_id)} · ${esc(p.status)}</span><span class="ptx">${esc(p.summary)}</span>${p.status === 'PENDING_APPROVAL' ? `<span class="prop-act"><button class="btn" type="button" data-review="${esc(p.proposal_id)}" data-approve="1">Approve</button><button class="btn" type="button" data-review="${esc(p.proposal_id)}" data-approve="0">Reject</button></span>` : ''}</li>`).join('')}</ul>`;
}
async function send(req) {
  const my = ++APP.seq;
  APP.last = req; setState('loading');
  if (innerWidth < 821) $('.app-main').scrollIntoView({ block: 'start', behavior: RM.matches ? 'auto' : 'smooth' });
  try { const res = await req.run(); if (my !== APP.seq) return; APP.res = res; setState('populated'); }
  catch (e) { if (my !== APP.seq) return; APP.err = e; setState('error'); }
  loadReceipts(); refreshStatus();
}
const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
function kv(s) { const o = {}; list(s).forEach((p) => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }); return o; }
const hint = (id, t) => { $(id).textContent = t; };
$('#askForm').addEventListener('submit', (e) => {
  e.preventDefault(); const q = $('#askQ').value.trim();
  if (q.length < 2) { hint('#askHint', 'Write a question first.'); $('#askQ').focus(); return; } hint('#askHint', '');
  const role = $('#askRole').value;
  send({ label: 'POST /v1/ask', view: VIEWS.ask, run: () => post('/v1/ask', { question: q, user_id: USER, role, org_id: 'org-us' }) });
});
$('#queryForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const body = { concept_id: $('#qConcept').value, role: $('#qRole').value, org_id: $('#qOrg').value, allow_cross_org: $('#qCross').checked, group_by: list($('#qGroup').value), filters: kv($('#qFilters').value), requested_fields: list($('#qFields').value), requested_epistemic_label: $('#qLabel').value || null };
  if (!body.concept_id) { hint('#qHint', 'Concepts did not load; press Retry on the status line.'); return; } hint('#qHint', '');
  send({ label: 'POST /v1/query', view: VIEWS.query, run: () => runQuery(body) });
});
$('#qPresets').addEventListener('click', (e) => {
  const b = e.target.closest('[data-case]'); if (!b) return; const c = caseById[b.dataset.case].body;
  $('#qConcept').value = c.concept_id; $('#qRole').value = c.role; $('#qOrg').value = c.org_id; $('#qCross').checked = false;
  $('#qGroup').value = (c.group_by || []).join(', '); $('#qFilters').value = Object.entries(c.filters || {}).map(([k, v]) => k + '=' + v).join(', ');
  $('#qFields').value = (c.requested_fields || []).join(', '); $('#qLabel').value = c.requested_epistemic_label || '';
  $('#queryForm').requestSubmit();
});
$('#compileForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const body = { concept_id: $('#cConcept').value, dialect: $('#cDialect').value, user_id: USER, role: $('#cRole').value, org_id: 'org-us', group_by: list($('#cGroup').value), filters: kv($('#cFilters').value) };
  send({ label: 'POST /v1/compile', view: VIEWS.compile, run: () => post('/v1/compile', body) });
});
$('#gateForm').addEventListener('submit', (e) => { e.preventDefault(); send({ label: 'GET /v1/eval', view: VIEWS.gate, run: () => api('/v1/eval') }); });
async function reviewRun(id, approve) {
  const meaning = $('#rvMeaning').value.trim();
  if (meaning.length < 10) throw new ApiError('The signature meaning needs at least 10 characters (overrides.py:103).', 0);
  const prop = await post('/v1/proposals/' + encodeURIComponent(id) + '/review', { reviewer_id: 'studio-reviewer', reviewer_role: $('#rvRole').value, approve, meaning });
  const [all, dpo] = await Promise.all([api('/v1/proposals'), api('/v1/proposals/export-dpo')]);
  return { proposal: prop, all, dpo };
}
$('#reviewForm').addEventListener('submit', (e) => {
  e.preventDefault();
  if (!APP.receipt) { hint('#rvHint', 'Run a query or ask a question first: an override points at its receipt.'); return; }
  const summary = $('#rvSummary').value.trim(), rationale = $('#rvRationale').value.trim();
  if (!summary) { hint('#rvHint', 'Write a summary.'); $('#rvSummary').focus(); return; }
  if (rationale.length < 10) { hint('#rvHint', 'The rationale needs at least 10 characters (overrides.py:58).'); $('#rvRationale').focus(); return; }
  hint('#rvHint', '');
  const r = APP.receipt;
  send({ label: 'POST /v1/proposals', view: VIEWS.review, run: async () => { const prop = await post('/v1/proposals', { kind: $('#rvKind').value, concept_id: r.concept, receipt_hash: r.hash, proposed_by: USER, summary, rationale }); const all = await api('/v1/proposals'); return { proposal: prop, all, dpo: null }; } });
});
$('#view').addEventListener('click', (e) => {
  const b = e.target.closest('[data-review]'); if (!b) return;
  const id = b.dataset.review, approve = b.dataset.approve === '1';
  APP.tab = 'review'; renderTabs();
  send({ label: 'POST /v1/proposals/' + id + '/review', view: VIEWS.review, run: () => reviewRun(id, approve) });
});
$$('[data-tab]').forEach((b) => b.addEventListener('click', () => { APP.tab = b.dataset.tab; renderTabs(); }));
/* receipt ledger (live GET /v1/receipts) */
async function loadReceipts() {
  const box = $('#auditBox');
  if (!box.dataset.loaded) box.innerHTML = '<div class="sk" style="height:96px" aria-label="Loading receipts"></div>';
  try {
    const a = await api('/v1/receipts'); box.dataset.loaded = '1';
    $('#chainState').textContent = (a.chain_verified ? 'chain verified' : 'chain BROKEN') + ' · ' + a.count + ' receipts · merkle ' + String(a.merkle_root).slice(0, 10) + '…';
    if (!a.entries.length) { box.innerHTML = '<p class="note">No receipts yet. Every decision above appends one.</p>'; return; }
    const ev = a.entries.slice().reverse();
    box.innerHTML = `<div class="chain">${ev.slice(0, 4).map((e) => `<div class="link"><b>#${e.index}</b> ${esc(e.payload.status || e.payload.event || 'event')}<br>${esc(e.payload.concept_id || e.payload.proposal_id || '')}<br>prev ${esc(e.prev_hash.slice(0, 8))}…<br>hash ${esc(e.entry_hash.slice(0, 8))}…</div>`).join('')}</div>
    <div class="scroll" style="margin-top:12px"><table class="stack"><thead><tr><th>#</th><th>Time (UTC)</th><th>Status</th><th>Concept or proposal</th><th>Role</th><th>Entry hash</th></tr></thead><tbody>${ev.map((e) => `<tr><td data-l="#" class="mono">${e.index}</td><td data-l="Time" class="mono">${esc(String(e.timestamp_utc).slice(11, 19))}</td><td data-l="Status" class="mono">${esc(e.payload.status || e.payload.event || '—')}</td><td data-l="Concept">${esc(e.payload.concept_id || e.payload.proposal_id || '—')}</td><td data-l="Role" class="mono">${esc(e.payload.principal_role || e.payload.reviewer_role || '—')}</td><td data-l="Hash" class="mono">${esc(e.entry_hash.slice(0, 12))}…</td></tr>`).join('')}</tbody></table></div>`;
  } catch (e) {
    box.dataset.loaded = '';
    $('#chainState').textContent = 'receipts not loaded';
    box.innerHTML = `<div class="err" role="alert"><b>Receipts did not load.</b> <span class="note">${esc(e.message)}</span><div style="margin-top:10px"><button class="btn" type="button" id="auditRetry">Retry</button></div></div>`;
    $('#auditRetry').onclick = loadReceipts;
  }
}
$('#auditRefresh').addEventListener('click', loadReceipts);
$('#qPresets').innerHTML = CASES.map((c) => `<button class="btn" type="button" data-case="${c.id}">${esc(c.name)}</button>`).join('');
fillSelects(); renderTabs(); setState('empty');

/* ---------- Deck ---------- */
const deck = $('#deck'), slides = $$('.slide', deck);
let cur = 0;
const goSlide = (i) => { cur = Math.max(0, Math.min(slides.length - 1, i)); deck.scrollTo({ left: slides[cur].offsetLeft - deck.offsetLeft, behavior: RM.matches ? 'auto' : 'smooth' }); $('#deckCount').textContent = (cur + 1) + ' / ' + slides.length; };
$('#prevS').onclick = () => goSlide(cur - 1); $('#nextS').onclick = () => goSlide(cur + 1);
let st; deck.addEventListener('scroll', () => { clearTimeout(st); st = setTimeout(() => { const i = Math.round(deck.scrollLeft / (slides[0].offsetWidth + 16)); if (i !== cur) { cur = i; $('#deckCount').textContent = (cur + 1) + ' / ' + slides.length; } }, 80); });
document.addEventListener('keydown', (e) => {
  if ($('#p-deck').hidden || e.target.matches('input,textarea,select')) return;
  if (e.key === 'ArrowRight' || e.key === 'PageDown') { e.preventDefault(); goSlide(cur + 1); }
  if (e.key === 'ArrowLeft' || e.key === 'PageUp') { e.preventDefault(); goSlide(cur - 1); }
});
drawModel($('#deckModel'), { labels: false });
drawStack($('#deckStack'), 1, ['Catalog + role', 'Attestation', 'RLS + compile', 'Coverage', 'Freshness', 'Receipt']);
drawGhost($('#deckGhost'), 'Query latency', 'not measured · no benchmark');
drawGhost($('#ghost404'), 'Page not drawn', 'no route for this address');

/* ---------- Test ---------- */
const TASKS = [
  ['Watch a request get denied', 'On Home, run “Cross-org RLS bypass”. Expected: stamp DENIED, the rls:DENY check marked, the token stopped at the OKF catalog.', '#home'],
  ['Trace a number to its line', 'On Evidence, find which concepts the locked gate exercises. Expected: 3 of 10, eval_gate.py:48–199.', '#evidence'],
  ['Ask in plain English', 'In the Studio, ask “What was Q3 Net Revenue by customer segment?” as finance_analyst. Expected: VERIFIED, Enterprise 2,500,000 and SMB 1,700,000.', '#app'],
  ['Sign an override', 'After task 3, open Review, propose the override, then approve it. Expected: status APPROVED, a signature, and 1 or more DPO pairs.', '#app'],
  ['Reach the last slide by keyboard', 'Open the Deck, focus the slides and use the right arrow key until 5 / 5.', '#deck']
];
let marks = {}; try { marks = JSON.parse(lsGet('stp.marks') || '{}') || {}; } catch (e) { marks = {}; }
$('#tasks').innerHTML = TASKS.map((t, i) => `<li><span class="n">${i + 1}</span><div><strong>${esc(t[0])}</strong><p>${esc(t[1])}</p><a href="${t[2]}" style="font-size:14px">Start task ${i + 1}</a></div><fieldset class="pf" style="border:0;margin:0;padding:0"><legend class="note" style="padding:0;margin-bottom:4px">Task ${i + 1} result</legend><label><input type="radio" name="t${i}" value="pass"${marks['t' + i] === 'pass' ? ' checked' : ''}>Pass</label><label><input type="radio" name="t${i}" value="fail"${marks['t' + i] === 'fail' ? ' checked' : ''}>Fail</label></fieldset></li>`).join('');
$('#tasks').addEventListener('change', (e) => { if (e.target.name) { marks[e.target.name] = e.target.value; lsSet('stp.marks', JSON.stringify(marks)); } });
$('#testForm').addEventListener('submit', (e) => { e.preventDefault(); const n = TASKS.filter((t, i) => marks['t' + i] === 'pass').length, m = TASKS.filter((t, i) => marks['t' + i]).length; const ok = $('#testOk'); ok.hidden = false; ok.textContent = `Recorded in this browser: ${n} pass of ${m} marked. Nothing sent.`; ok.setAttribute('tabindex', '-1'); ok.focus(); });

/* ---------- Router + menu ---------- */
const ROUTES = { home: 'p-home', how: 'p-how', evidence: 'p-evidence', app: 'p-app', deck: 'p-deck', test: 'p-test' };
function route() {
  const h = (location.hash || '#home').slice(1) || 'home';
  const id = ROUTES[h] || 'p-404';
  $$('section.page').forEach((s) => { s.hidden = s.id !== id; });
  $$('nav.main a').forEach((a) => { if (a.getAttribute('href') === '#' + h) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); });
  document.title = 'Semantic Trust Plane — ' + ($('#' + id).dataset.title || 'studio');
  $('#mainNav').classList.remove('open'); $('#menuBtn').setAttribute('aria-expanded', 'false');
  if (id === 'p-home') drawHero();
  if (id === 'p-app') loadReceipts();
  if (id === 'p-deck') { cur = 0; $('#deckCount').textContent = '1 / 5'; deck.scrollLeft = 0; }
  window.scrollTo(0, 0);
}
$('#mainNav').addEventListener('click', (e) => { if (e.target.closest('a')) { $('#mainNav').classList.remove('open'); $('#menuBtn').setAttribute('aria-expanded', 'false'); } });
$('#menuBtn').addEventListener('click', () => { const o = $('#mainNav').classList.toggle('open'); $('#menuBtn').setAttribute('aria-expanded', o); if (o) $('#mainNav a').focus(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && $('#mainNav').classList.contains('open')) { $('#mainNav').classList.remove('open'); $('#menuBtn').setAttribute('aria-expanded', 'false'); $('#menuBtn').focus(); } });
document.addEventListener('click', (e) => { const l = e.target.closest('a[href^="#"]'); if (!l || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey) return; e.preventDefault(); const h = l.getAttribute('href'); if (location.hash !== h) location.hash = h; else route(); });
addEventListener('hashchange', route);
route();
refreshStatus();
}
