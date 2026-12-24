/* house-kit components.js: behaviour for the dialog, the tour rail, reveal and the theme switch. No dependencies.
   Everything it adds is optional: without it the page reads straight through (a dialog link shows its words in the page,
   a fold is a native <details>, the tour rail does not exist, nothing is hidden). */
(function () {
  'use strict';
  var root = document.documentElement;
  var reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)');
  root.classList.add('hk-js');
  if (!(reduce && reduce.matches)) root.classList.add('hk-motion');

  /* ---- reveal: words arrive once, when first seen (rise 8px, never sideways) ---- */
  var rv = [].slice.call(document.querySelectorAll('.hk-reveal'));
  if (rv.length && 'IntersectionObserver' in window && root.classList.contains('hk-motion')) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('is-in'); io.unobserve(e.target); } });
    }, { rootMargin: '0px 0px -8% 0px' });
    rv.forEach(function (el) { io.observe(el); });
  } else rv.forEach(function (el) { el.classList.add('is-in'); });

  /* ---- dialog: <a href="#id" data-hk-open> opens <dialog id class="hk-dialog"> as a modal ---- */
  [].forEach.call(document.querySelectorAll('[data-hk-open]'), function (t) {
    var id = (t.getAttribute('data-hk-open') || t.getAttribute('href') || '').replace(/^#/, '');
    var d = document.getElementById(id);
    if (!d || !d.showModal) return;
    t.setAttribute('aria-haspopup', 'dialog');
    if (t.tagName === 'A') { t.setAttribute('role', 'button'); t.addEventListener('keydown', function (e) { if (e.key === ' ') { e.preventDefault(); t.click(); } }); }
    t.addEventListener('click', function (e) {
      e.preventDefault();
      d.showModal();
      var h = d.querySelector('[data-hk-focus]') || d.querySelector('h2');
      if (h) { h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true }); }
    });
    d.addEventListener('close', function () { if (t.isConnected) t.focus(); });
  });
  [].forEach.call(document.querySelectorAll('dialog.hk-dialog'), function (d) {
    d.addEventListener('click', function (e) {          // a click on the backdrop closes it
      if (e.target !== d) return;
      var r = d.getBoundingClientRect();
      if (e.clientY < r.top || e.clientY > r.bottom || e.clientX < r.left || e.clientX > r.right) d.close();
    });
  });

  /* ---- theme switch: <button data-hk-theme>. Cycles system -> light -> dark; remembers the choice if it can ---- */
  var tb = document.querySelector('[data-hk-theme]');
  if (tb) {
    var key = 'hk-theme';
    try { var saved = localStorage.getItem(key); if (saved) root.setAttribute('data-theme', saved); } catch (e) {}
    var label = function () { var t = root.getAttribute('data-theme'); tb.textContent = t === 'dark' ? 'Theme: dark' : t === 'light' ? 'Theme: light' : 'Theme: auto'; };
    label();
    tb.addEventListener('click', function () {
      var t = root.getAttribute('data-theme'), n = t === 'light' ? 'dark' : t === 'dark' ? null : 'light';
      if (n) root.setAttribute('data-theme', n); else root.removeAttribute('data-theme');
      try { if (n) localStorage.setItem(key, n); else localStorage.removeItem(key); } catch (e) {}
      label();
    });
  }

  /* ---- tour rail: sections marked data-hk-stop (with data-hk-code="A1") become stops; [data-hk-tour-start] begins ---- */
  var stops = [].slice.call(document.querySelectorAll('[data-hk-stop]'));
  var starts = [].slice.call(document.querySelectorAll('[data-hk-tour-start]'));
  if (!stops.length || !starts.length) return;
  var rail = null, at = -1, seen = {}, buttons = [];
  function heading(s) { return s.querySelector('h2,h3') || s; }
  function build() {
    rail = document.createElement('div');
    rail.className = 'hk-tour';
    rail.setAttribute('role', 'group');
    rail.setAttribute('aria-label', 'Tour of this page');
    rail.hidden = true;
    rail.innerHTML = '<span class="hk-tour__title">TOUR</span><ol class="hk-tour__stops"></ol>' +
      '<span class="hk-tour__now" aria-live="polite"></span>' +
      '<span class="hk-tour__ctl"><button type="button" class="hk-tour__b" data-act="back">Back</button>' +
      '<button type="button" class="hk-tour__b" data-act="next">Next</button>' +
      '<button type="button" class="hk-tour__b" data-act="leave">Leave</button></span>';
    var ol = rail.querySelector('ol');
    stops.forEach(function (s, i) {
      var li = document.createElement('li'), b = document.createElement('button');
      b.type = 'button';
      b.textContent = s.getAttribute('data-hk-code') || String(i + 1);
      b.setAttribute('aria-label', 'Stop ' + (i + 1) + ', ' + heading(s).textContent.trim());
      b.addEventListener('click', function () { go(i); });
      li.appendChild(b); ol.appendChild(li); buttons.push(b);
    });
    rail.addEventListener('click', function (e) {
      var a = e.target.getAttribute && e.target.getAttribute('data-act');
      if (a === 'back') go(at - 1); else if (a === 'next') go(at + 1); else if (a === 'leave') leave();
    });
    document.body.appendChild(rail);
  }
  function paint() {
    buttons.forEach(function (b, i) {
      if (i === at) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      if (seen[i]) b.setAttribute('data-seen', ''); else b.removeAttribute('data-seen');
    });
    rail.querySelector('[data-act=back]').disabled = at <= 0;
    rail.querySelector('[data-act=next]').disabled = at >= stops.length - 1;
    rail.querySelector('.hk-tour__now').textContent = 'Stop ' + (at + 1) + ' of ' + stops.length + ': ' + heading(stops[at]).textContent.trim();
  }
  function go(i) {
    if (i < 0 || i >= stops.length) return;
    if (!rail) build();
    if (at >= 0 && i !== at) seen[at] = true;     // a stop is stamped when the reader moves on from it
    at = i; rail.hidden = false; root.classList.add('hk-tour-on');
    paint();
    var h = heading(stops[i]);                     // focus moves first, then the page
    h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true });
    stops[i].scrollIntoView({ behavior: (reduce && reduce.matches) ? 'auto' : 'smooth', block: 'start' });
  }
  function leave() {
    if (!rail) return;
    rail.hidden = true; root.classList.remove('hk-tour-on');
    var s = starts[0]; if (s) s.focus();
  }
  starts.forEach(function (s) { s.addEventListener('click', function (e) { e.preventDefault(); go(at < 0 ? 0 : at); }); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && rail && !rail.hidden && !document.querySelector('dialog[open]')) leave(); });
})();
