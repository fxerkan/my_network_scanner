/* MyNeS static docs: theme, mobile nav, copy buttons, TOC highlight, search */
(function () {
  var root = document.documentElement, body = document.body;

  // theme
  var themeBtn = document.querySelector('.theme-btn');
  function isDark() {
    var t = root.dataset.theme;
    return t ? t === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  }
  if (themeBtn) themeBtn.addEventListener('click', function () {
    var t = isDark() ? 'light' : 'dark';
    root.dataset.theme = t;
    try { localStorage.setItem('mynes-docs-theme', t); } catch (e) {}
  });

  // mobile drawer
  var menuBtn = document.querySelector('.menu-btn'), overlay = document.querySelector('.overlay');
  function setNav(open) {
    body.classList.toggle('nav-open', open);
    if (menuBtn) menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (overlay) overlay.hidden = !open;
  }
  if (menuBtn) menuBtn.addEventListener('click', function () { setNav(!body.classList.contains('nav-open')); });
  if (overlay) overlay.addEventListener('click', function () { setNav(false); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') setNav(false); });

  // copy buttons
  document.querySelectorAll('.code').forEach(function (block) {
    var btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'copy-btn'; btn.textContent = body.dataset.copy || 'Copy';
    btn.addEventListener('click', function () {
      var text = block.querySelector('code').innerText;
      var done = function () {
        btn.textContent = body.dataset.copied || 'Copied';
        setTimeout(function () { btn.textContent = body.dataset.copy || 'Copy'; }, 1500);
      };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, done);
      else { var ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); } catch (e) {} ta.remove(); done(); }
    });
    block.appendChild(btn);
  });

  // TOC scroll spy
  var tocLinks = Array.prototype.slice.call(document.querySelectorAll('.toc a'));
  if (tocLinks.length && 'IntersectionObserver' in window) {
    var map = {};
    tocLinks.forEach(function (a) { map[decodeURIComponent(a.hash.slice(1))] = a; });
    var obs = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting && map[en.target.id]) {
          tocLinks.forEach(function (a) { a.classList.remove('active'); });
          map[en.target.id].classList.add('active');
        }
      });
    }, { rootMargin: '-70px 0px -70% 0px' });
    document.querySelectorAll('.prose h2[id], .prose h3[id]').forEach(function (h) { obs.observe(h); });
  }

  // search
  var input = document.getElementById('search'), list = document.getElementById('search-results');
  if (!input || !list) return;
  var index = null, sel = -1;
  function load() {
    if (index) return Promise.resolve(index);
    return fetch('search.json').then(function (r) { return r.json(); }).then(function (d) { index = d; return d; });
  }
  function norm(s) { return (s || '').toLocaleLowerCase(body.dataset.locale).normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/ı/g, 'i'); }
  function esc(s) { return s.replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function snippet(text, term) {
    var i = norm(text).indexOf(term);
    if (i < 0) return esc(text.slice(0, 110));
    var s = Math.max(0, i - 40), part = text.slice(s, i + term.length + 70);
    var j = i - s;
    return (s ? '…' : '') + esc(part.slice(0, j)) + '<mark>' + esc(part.slice(j, j + term.length)) + '</mark>' + esc(part.slice(j + term.length)) + '…';
  }
  function search(q) {
    var terms = norm(q).split(/\s+/).filter(Boolean);
    if (!terms.length) { list.hidden = true; return; }
    var res = [];
    index.forEach(function (p) {
      var title = norm(p.t), text = norm(p.d + ' ' + p.x), score = 0, ok = true;
      terms.forEach(function (t) {
        if (title.indexOf(t) >= 0) score += 10;
        else if (text.indexOf(t) >= 0) score += 1;
        else ok = false;
      });
      if (!ok) return;
      var head = null;
      p.h.forEach(function (h) { if (!head && norm(h[1]).indexOf(terms[0]) >= 0) head = h; });
      res.push({ s: score + (head ? 3 : 0), p: p, h: head });
    });
    res.sort(function (a, b) { return b.s - a.s; });
    sel = -1;
    list.innerHTML = res.length ? res.slice(0, 8).map(function (r) {
      var url = r.p.u + (r.h ? '#' + r.h[0] : '');
      return '<li><a href="' + url + '"><strong>' + esc(r.p.t) + (r.h ? ' › ' + esc(r.h[1]) : '') + '</strong><small>' +
        snippet(r.p.x, terms[0]) + '</small></a></li>';
    }).join('') : '<li class="empty">' + esc(body.dataset.noresults || 'No results') + '</li>';
    list.hidden = false;
  }
  input.addEventListener('focus', load);
  input.addEventListener('input', function () { var q = input.value; load().then(function () { search(q); }); });
  input.addEventListener('keydown', function (e) {
    var links = list.querySelectorAll('a');
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      sel = Math.max(0, Math.min(links.length - 1, sel + (e.key === 'ArrowDown' ? 1 : -1)));
      links.forEach(function (a, i) { a.classList.toggle('sel', i === sel); });
    } else if (e.key === 'Enter' && links.length) {
      location.href = links[Math.max(sel, 0)].getAttribute('href');
    } else if (e.key === 'Escape') { list.hidden = true; input.blur(); }
  });
  document.addEventListener('click', function (e) { if (!e.target.closest('.search')) list.hidden = true; });
  document.addEventListener('keydown', function (e) {
    if (e.key === '/' && document.activeElement !== input && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); input.focus(); }
  });
})();
