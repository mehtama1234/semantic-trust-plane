/* house-kit premium.js (v2): behaviour for the premium pieces. No dependencies, no framework, nothing sent anywhere.
   Load it in <head> WITHOUT defer, so the quiet first-view reveal can hold the drawing before the first paint:
       <script src="house-kit/premium.js"></script>
   It sets two classes on <html> at once and waits for the page for everything else. Without it every piece still reads:
   the fold shows every row, the palette's search link shows a plain list, the seal shows its build-time fingerprint,
   the sliver shows its written state, the slip for a returning reader simply does not appear.
   Reduced motion: nothing moves. Storage: two keys at most per page, each in try/catch; a reader can forget them.
   Hooks (set before the page loads, or any time before use):
     window.HK_SEAL_HASH = function (text) { return Promise<string hex> }   your own fingerprint (default: SHA-256 in the browser)
*/
(function () {
  'use strict';
  var root = document.documentElement;
  var reduce = false;
  try { reduce = matchMedia('(prefers-reduced-motion: reduce)').matches; } catch (e) {}
  root.classList.add('hk-js');
  if (!reduce) root.classList.add('hk-motion');

  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); return true; } catch (e) { return null; } }
  function $$(sel, el) { return [].slice.call((el || document).querySelectorAll(sel)); }
  function iso(d) { function z(n) { return (n < 10 ? '0' : '') + n; } return d.getFullYear() + '-' + z(d.getMonth() + 1) + '-' + z(d.getDate()); }
  var MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function nice(s) { var p = s.split('-'); return (+p[2]) + ' ' + MON[+p[1] - 1] + ' ' + p[0]; }

  /* ---- quiet first-view reveal: decided now, before paint. Plays on a page's first visit only, then never again ---- */
  var FIRST_KEY = 'hk-first:' + location.pathname;
  var firstRun = !reduce && store(FIRST_KEY) === null && store(FIRST_KEY + ':probe', '1') === true;
  store(FIRST_KEY + ':probe', null);
  if (firstRun) root.classList.add('hk-first-run');

  var HK = window.HK = window.HK || {};

  /* ---- fingerprint: SHA-256 by default; a project may hand in its own (a real signature service, say) ---- */
  HK.hash = function (text) {
    if (typeof window.HK_SEAL_HASH === 'function') return Promise.resolve(window.HK_SEAL_HASH(text));
    if (!(window.crypto && crypto.subtle && window.TextEncoder)) return Promise.resolve(null);
    return crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)).then(function (b) {
      return [].map.call(new Uint8Array(b), function (x) { return (x < 16 ? '0' : '') + x.toString(16); }).join('');
    });
  };
  HK.short = function (hex) { return hex ? hex.slice(0, 16).replace(/(.{4})(?=.)/g, '$1 ') : 'Not recorded'; };

  function ready(fn) { if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fn); else fn(); }

  ready(function () {
    /* ---- first-view reveal: only a figure on the first screen is held back; it sets down once, then its labels arrive.
           Anything further down the page is never hidden, so nothing waits on scrolling ---- */
    if (firstRun) {
      var armed = $$('[data-hk-first]').filter(function (f) { var r = f.getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0; });
      armed.forEach(function (f) {
        $$('.dk > *', f).forEach(function (el, i) { el.style.setProperty('--i', Math.min(i, 40)); });
        $$('.hk-co', f).forEach(function (el, i) { el.style.setProperty('--i', i); });
        f.classList.add('is-arm');
      });
      if (armed.length) store(FIRST_KEY, iso(new Date()));
      requestAnimationFrame(function () { requestAnimationFrame(function () { armed.forEach(function (f) { f.classList.add('is-in'); }); }); });
      setTimeout(function () { armed.forEach(function (f) { f.classList.remove('is-arm', 'is-in'); }); root.classList.remove('hk-first-run'); }, 1800);
    }

    /* ---- callouts: a label that would cross its figure's edge slides back inside, along its own line ---- */
    function fit() {
      $$('.hk-stage').forEach(function (st) {
        var s = st.getBoundingClientRect();
        $$('.hk-co', st).forEach(function (c) {
          c.style.setProperty('--dx', '0px');
          var r = c.getBoundingClientRect(), dx = 0;
          if (r.left < s.left) dx = s.left - r.left; else if (r.right > s.right) dx = s.right - r.right;
          if (dx) c.style.setProperty('--dx', dx.toFixed(1) + 'px');
        });
      });
    }
    fit(); addEventListener('resize', fit);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(fit);

    /* ---- sliver: the step in view sets the bar; each step is a section marked data-hk-step ---- */
    $$('[data-hk-sliver]').forEach(function (bar) {
      var segs = $$('li', bar), steps = $$('[data-hk-step]');
      var label = bar.getAttribute('aria-label') || '';
      if (!steps.length || steps.length !== segs.length) return;
      var tick = false;
      function pick() {
        tick = false;
        var line = innerHeight * .35, at = 0, p = 0;
        steps.forEach(function (s, i) { var r = s.getBoundingClientRect(); if (r.top <= line) { at = i; p = Math.max(0, Math.min(1, (line - r.top) / Math.max(1, r.height))); } });
        segs.forEach(function (li, i) {
          if (li.getAttribute('data-fixed') === 'notrun') return;
          li.setAttribute('data-state', i < at ? 'done' : i === at ? 'here' : 'todo');
          if (i === at) li.style.setProperty('--p', p.toFixed(3));
        });
        bar.setAttribute('aria-label', label.replace(/\d+ of \d+/, (at + 1) + ' of ' + segs.length));
      }
      segs.forEach(function (li) { if (li.getAttribute('data-state') === 'notrun') li.setAttribute('data-fixed', 'notrun'); });
      addEventListener('scroll', function () { if (!tick) { tick = true; requestAnimationFrame(pick); } }, { passive: true });
      pick();
    });

    /* ---- since you were here: the browser keeps the date of the last visit; nothing is sent ---- */
    $$('[data-hk-since]').forEach(function (slip) {
      var key = 'hk-visit:' + (slip.getAttribute('data-key') || location.pathname);
      var last = store(key), today = iso(new Date());
      if (!last && slip.hasAttribute('data-demo-last')) last = slip.getAttribute('data-demo-last');   // a demo page only: shows the slip on a first visit
      if (store(key, today) !== true && !slip.hasAttribute('data-demo-last')) return;                  // no storage, no slip
      var data = [];
      try { data = JSON.parse((slip.querySelector('script[type="application/json"]') || {}).textContent || '[]'); } catch (e) { data = []; }
      if (!/^\d{4}-\d{2}-\d{2}$/.test(last || '')) return;
      var since = data.filter(function (d) { return d.date > last; });
      $$('[data-hk-changed]').forEach(function (el) { if (el.getAttribute('data-hk-changed') > last) el.setAttribute('data-hk-new', ''); });
      if (!since.length) return;
      var ul = slip.querySelector('ul'), t = slip.querySelector('time');
      since.slice(-4).reverse().forEach(function (d) { var li = document.createElement('li'); li.textContent = d.text; ul.appendChild(li); });
      if (t) { t.textContent = nice(last); t.setAttribute('datetime', last); }
      function away(forget) {
        if (forget) store(key, null);
        slip.hidden = true;
        $$('[data-hk-new]').forEach(function (el) { el.removeAttribute('data-hk-new'); });
        var m = document.querySelector('main') || document.body; if (!m.hasAttribute('tabindex')) m.setAttribute('tabindex', '-1'); m.focus({ preventScroll: true });
      }
      var f = slip.querySelector('[data-hk-since-forget]'), c = slip.querySelector('[data-hk-since-close]');
      if (f) f.addEventListener('click', function () { away(true); });
      if (c) c.addEventListener('click', function () { away(false); });
      slip.hidden = false;
    });

    /* ---- fingerprint seal: data-hk-seal-of="#id" names what is fingerprinted; data-hk-seal-expect is the value written at build ---- */
    function sealOf(seal) { var t = document.querySelector(seal.getAttribute('data-hk-seal-of') || '#none'); return t ? t.textContent.replace(/\s+/g, ' ').trim() : null; }
    function showHash(seal, hex, was) {
      var out = seal.querySelector('[data-hk-seal-hash]'); if (!out) return;
      var s = HK.short(hex), w = was ? HK.short(was) : null;
      out.textContent = '';
      if (!w || w === s) { out.textContent = s; return; }
      for (var i = 0; i < s.length; i++) {   // a changed character is underlined and bold, never colour alone
        if (s[i] !== w[i]) { var m = document.createElement('mark'); m.textContent = s[i]; out.appendChild(m); } else out.appendChild(document.createTextNode(s[i]));
      }
    }
    $$('[data-hk-seal]').forEach(function (seal) {
      var expect = seal.getAttribute('data-hk-seal-expect'), text = sealOf(seal), note = seal.querySelector('.hk-seal__note');
      if (!expect || text === null) return;
      HK.hash(text).then(function (hex) {
        if (!hex) return;
        if (hex === expect) { seal.setAttribute('data-state', 'sealed'); showHash(seal, hex); }
        else { seal.setAttribute('data-state', 'broken'); showHash(seal, hex, expect); if (note) note.textContent = 'Seal broken: the words changed after sealing. Bold marks the changed characters.'; }
      });
    });
    HK.seal = function (seal) {
      var text = sealOf(seal);
      return HK.hash(text || '').then(function (hex) {
        seal.setAttribute('data-state', 'sealed');
        seal.setAttribute('data-hk-seal-expect', hex || '');
        showHash(seal, hex);
        seal.classList.add('is-pressed');
        return hex;
      });
    };

    /* ---- freeze the job: the choices lock, one fingerprint covers them all, and the job can only be copied, not edited ---- */
    $$('[data-hk-freeze]').forEach(function (form) {
      var btn = form.querySelector('[data-hk-freeze-go]'), out = form.querySelector('.hk-freeze__out'), seal = document.querySelector(form.getAttribute('data-hk-freeze'));
      if (!btn) return;
      btn.hidden = false;
      function said() { return $$('fieldset', form).map(function (f) { var c = f.querySelector('input:checked'); return f.querySelector('legend').textContent.trim() + ': ' + (c ? c.value : 'none'); }).join('\n'); }
      btn.addEventListener('click', function () {
        if (form.getAttribute('data-state') === 'frozen') {   // a frozen job is never edited: this opens a new draft from it
          $$('input', form).forEach(function (i) { i.disabled = false; });
          form.setAttribute('data-state', 'open'); btn.textContent = 'Freeze the job';
          if (seal) { seal.setAttribute('data-state', 'open'); var h = seal.querySelector('[data-hk-seal-hash]'); if (h) h.textContent = 'Not sealed yet'; }
          if (out) out.textContent = 'A new draft, copied from the frozen job. The frozen job is kept as it was.';
          return;
        }
        var src = document.querySelector(seal ? seal.getAttribute('data-hk-seal-of') : '#none');
        if (src) src.textContent = said();
        $$('input', form).forEach(function (i) { i.disabled = true; });
        form.setAttribute('data-state', 'frozen'); btn.textContent = 'Start a new job from this one';
        (seal ? HK.seal(seal) : Promise.resolve(null)).then(function (hex) {
          if (out) out.textContent = 'Frozen. One fingerprint covers all three choices' + (hex ? ': ' + HK.short(hex) + '.' : '.');
        });
      });
    });

    /* ---- table fold: the first rows show; the rest open on request. Without script every row shows ---- */
    $$('[data-hk-tfold]').forEach(function (w) {
      var n = +w.getAttribute('data-rows') || 4, rows = $$('tbody tr', w), btn = w.querySelector('.hk-tfold__btn');
      if (rows.length <= n || !btn) { if (btn) btn.remove(); return; }
      rows.forEach(function (r, i) { if (i >= n) r.classList.add('hk-tfold__more'); });
      var lab = btn.querySelector('span') || btn, body = w.querySelector('tbody');
      if (body && !body.id) body.id = 'hk-tf-' + Math.random().toString(36).slice(2, 8);
      btn.setAttribute('aria-controls', body.id);
      function paint(open) {
        w.classList.toggle('is-open', open); btn.setAttribute('aria-expanded', String(open));
        lab.textContent = open ? 'Show the first ' + n + ' rows only' : 'Show all ' + rows.length + ' rows (' + (rows.length - n) + ' more)';
      }
      btn.addEventListener('click', function () {
        var o = !w.classList.contains('is-open'); paint(o);
        if (o) { rows[n].setAttribute('tabindex', '-1'); rows[n].focus({ preventScroll: true }); }   // focus goes to the first row that just appeared
      });
      paint(false);
    });

    /* ---- loupe: off until pressed; arrows move it, + and - change the power, Esc puts it down ---- */
    if (window.PointerEvent) $$('figure[data-hk-loupe]').forEach(function (fig) {
      var stage = fig.querySelector('.hk-stage'), base = stage && stage.querySelector('svg');
      if (!base) return;
      var label = (fig.querySelector('[data-hk-label]') || {}).textContent || '';
      var bar = document.createElement('div'); bar.className = 'hk-loupe-bar';
      function mk(t, a) { var b = document.createElement('button'); b.type = 'button'; b.textContent = t; if (a) b.setAttribute('aria-label', a); return b; }
      var btn = mk('Magnify: off'), less = mk('−', 'Less power'), more = mk('+', 'More power');
      btn.setAttribute('aria-pressed', 'false'); less.hidden = more.hidden = true;
      bar.appendChild(less); bar.appendChild(more); bar.appendChild(btn);
      var plate = fig.querySelector('figcaption'); if (plate) plate.appendChild(bar); else fig.insertBefore(bar, fig.firstChild);
      var lens = document.createElement('div'), tag = document.createElement('p');
      lens.className = 'hk-lens'; lens.setAttribute('aria-hidden', 'true'); lens.hidden = true;
      tag.className = 'hk-lens__tag'; tag.setAttribute('aria-hidden', 'true'); tag.hidden = true;
      var clone = base.cloneNode(true);
      $$('[id]', clone).forEach(function (e) { e.removeAttribute('id'); });
      ['id', 'role', 'aria-label'].forEach(function (a) { clone.removeAttribute(a); });
      clone.setAttribute('aria-hidden', 'true'); clone.setAttribute('focusable', 'false');
      lens.appendChild(clone); stage.appendChild(lens); stage.appendChild(tag);
      var Z = 2.5, fx = .5, fy = .5, on = false;
      function draw() {
        var r = base.getBoundingClientRect(), s = stage.getBoundingClientRect(), d = lens.offsetWidth || 220;
        var x = fx * r.width, y = fy * r.height;
        clone.style.width = (r.width * Z) + 'px'; clone.style.height = (r.height * Z) + 'px';
        clone.style.left = (-x * Z + d / 2) + 'px'; clone.style.top = (-y * Z + d / 2) + 'px';
        var lx = Math.max(d / 2, Math.min(s.width - d / 2, x + r.left - s.left)), ly = y + r.top - s.top;
        lens.style.left = lx + 'px'; lens.style.top = ly + 'px';
        tag.textContent = label + ' · ×' + Z;   // the figure's own label, then the power; the label itself is unchanged
        tag.style.left = lx + 'px'; tag.style.top = (ly + d / 2 + 10) + 'px';
      }
      function set(v) {
        on = v; lens.hidden = tag.hidden = less.hidden = more.hidden = !v; fig.classList.toggle('is-loupe', v);
        btn.setAttribute('aria-pressed', String(v)); btn.textContent = 'Magnify: ' + (v ? 'on' : 'off');
        if (v) { stage.tabIndex = 0; stage.setAttribute('aria-label', 'Magnified view. Arrow keys move the lens; plus and minus change the power; Escape puts it down.'); draw(); }
        else { stage.removeAttribute('tabindex'); stage.removeAttribute('aria-label'); }
      }
      function at(e) {
        var r = base.getBoundingClientRect(), oy = e.pointerType === 'touch' ? -((lens.offsetWidth || 220) / 2 + 24) : 0;
        fx = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)); fy = Math.max(0, Math.min(1, (e.clientY - r.top + oy) / r.height)); draw();
      }
      btn.addEventListener('click', function () { set(!on); if (on) stage.focus({ preventScroll: true }); });
      less.addEventListener('click', function () { Z = Math.max(1.5, Z - .5); draw(); });
      more.addEventListener('click', function () { Z = Math.min(4, Z + .5); draw(); });
      stage.addEventListener('pointermove', function (e) { if (on) at(e); });
      stage.addEventListener('pointerdown', function (e) { if (on) at(e); });
      stage.addEventListener('keydown', function (e) {
        if (!on) return;
        var k = e.key, st = .03;
        if (k === 'ArrowLeft') fx -= st; else if (k === 'ArrowRight') fx += st; else if (k === 'ArrowUp') fy -= st; else if (k === 'ArrowDown') fy += st;
        else if (k === '+' || k === '=') Z = Math.min(4, Z + .5); else if (k === '-') Z = Math.max(1.5, Z - .5);
        else if (k === 'Escape') { set(false); btn.focus(); return; } else return;
        e.preventDefault(); fx = Math.max(0, Math.min(1, fx)); fy = Math.max(0, Math.min(1, fy)); draw();
      });
      addEventListener('resize', function () { if (on) draw(); });
    });

    /* ---- command palette: Ctrl K, Cmd K or "/" opens it; type to narrow; arrows and Enter; Esc closes ---- */
    var pal = document.querySelector('dialog.hk-palette');
    if (pal && pal.showModal) {
      var input = pal.querySelector('input'), opts = $$('[role=option]', pal), none = pal.querySelector('.hk-palette__none'), sel = -1, opener = null;
      opts.forEach(function (o, i) { if (!o.id) o.id = 'hk-opt-' + i; var a = o.querySelector('a'); if (a) a.tabIndex = -1; });
      function shown() { return opts.filter(function (o) { return !o.hidden; }); }
      function mark(i) {
        var v = shown(); sel = v.length ? (i + v.length) % v.length : -1;
        opts.forEach(function (o) { o.setAttribute('aria-selected', 'false'); });
        if (sel >= 0) { v[sel].setAttribute('aria-selected', 'true'); input.setAttribute('aria-activedescendant', v[sel].id); v[sel].scrollIntoView({ block: 'nearest' }); }
        else input.removeAttribute('aria-activedescendant');
      }
      function filter() {
        var q = input.value.trim().toLowerCase();
        opts.forEach(function (o) { o.hidden = q && o.textContent.toLowerCase().indexOf(q) < 0; });
        $$('.hk-palette__g', pal).forEach(function (g) { var n = g.nextElementSibling, any = false; while (n && !n.classList.contains('hk-palette__g')) { if (!n.hidden) any = true; n = n.nextElementSibling; } g.hidden = !any; });
        if (none) none.hidden = shown().length > 0;
        mark(0);
      }
      function open(e) { if (e) e.preventDefault(); if (pal.open) return; opener = document.activeElement; input.value = ''; filter(); pal.showModal(); input.focus(); }
      function go() { var v = shown()[sel]; if (!v) return; var a = v.querySelector('a'); pal.close(); if (a) a.click(); }
      input.addEventListener('input', filter);
      input.addEventListener('keydown', function (e) {
        if (e.key === 'ArrowDown') { e.preventDefault(); mark(sel + 1); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); mark(sel - 1); }
        else if (e.key === 'Home') { e.preventDefault(); mark(0); }
        else if (e.key === 'End') { e.preventDefault(); mark(shown().length - 1); }
        else if (e.key === 'Enter') { e.preventDefault(); go(); }
      });
      opts.forEach(function (o) { o.addEventListener('click', function (e) { if (e.target.closest('a')) { pal.close(); } }); o.addEventListener('mousemove', function () { mark(shown().indexOf(o)); }); });
      pal.addEventListener('click', function (e) { if (e.target === pal) { var r = pal.getBoundingClientRect(); if (e.clientY < r.top || e.clientY > r.bottom || e.clientX < r.left || e.clientX > r.right) pal.close(); } });
      pal.addEventListener('close', function () { if (opener && opener.focus && opener.isConnected) opener.focus(); });
      $$('[data-hk-palette-open]').forEach(function (b) { b.setAttribute('aria-haspopup', 'dialog'); b.addEventListener('click', open); });
      document.addEventListener('keydown', function (e) {
        var typing = /^(INPUT|TEXTAREA|SELECT)$/.test((e.target.tagName || '')) || e.target.isContentEditable;
        if ((e.key === 'k' || e.key === 'K') && (e.metaKey || e.ctrlKey)) open(e);
        else if (e.key === '/' && !typing && !pal.open) open(e);
      });
    }

    /* ---- segmented switches (aria-pressed): one pressed at a time ---- */
    $$('.hk-seg').forEach(function (g) {
      var bs = $$('button[aria-pressed]', g);
      bs.forEach(function (b) { b.addEventListener('click', function () { bs.forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); }); }); });
    });
  });
})();
