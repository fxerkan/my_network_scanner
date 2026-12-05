#!/usr/bin/env python3
"""Build static HTML docs for GitHub Pages from docs/<locale>/*.mdx.

Stdlib only. Reads docs.json (sidebar per locale) and writes
docs/<locale>/<page>.html, docs/<locale>/search.json and the docs block in
docs/sitemap.xml. The .mdx sources and docs.json stay the source of truth
(docs.page renders them too).

Usage: python3 scripts/build_docs_html.py
"""
import html
import json
import re
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SITE = "https://mynes.fxerkan.com"
REPO = "https://github.com/fxerkan/my_network_scanner"
LOCALES = {"en": "English", "tr": "Türkçe"}
UI = {
    "en": {"home": "Home", "search": "Search docs…", "toc": "On this page", "prev": "Previous",
           "next": "Next", "menu": "Menu", "theme": "Toggle theme", "edit": "Edit this page on GitHub",
           "noresults": "No results", "copy": "Copy", "copied": "Copied", "docs": "Docs"},
    "tr": {"home": "Ana sayfa", "search": "Dokümanlarda ara…", "toc": "Bu sayfada", "prev": "Önceki",
           "next": "Sonraki", "menu": "Menü", "theme": "Temayı değiştir", "edit": "Bu sayfayı GitHub'da düzenle",
           "noresults": "Sonuç yok", "copy": "Kopyala", "copied": "Kopyalandı", "docs": "Dokümanlar"},
}


# ---------------------------------------------------------------- markdown

def slugify(text):
    """GitHub-style heading slug (what docs.page uses for anchors)."""
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text).strip().lower()
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in " -":
            out.append("-")
        elif ch == "_" or cat[0] in "LN":
            out.append(ch)
    return "".join(out)


def fix_href(url):
    if url.startswith(SITE + "/"):
        return "../" + url[len(SITE) + 1:]
    if url.startswith("/") and not url.startswith("//"):
        path, _, frag = url[1:].partition("#")
        path = path.strip("/")
        page = (path or "index") + ".html"
        return page + ("#" + frag if frag else "")
    return url


INLINE_TAGS = r"(?:br|img|a|kbd|sup|sub|b|i|strong|em|span|code|small|u|s)"


def esc_text(s):
    s = re.sub(r"&(?!#?\w+;)", "&amp;", s)
    s = re.sub(r"<(?!/?" + INLINE_TAGS + r"\b)", "&lt;", s)
    return s


def inline(s):
    codes = []

    def keep(m):
        codes.append("<code>" + html.escape(m.group(2)) + "</code>")
        return "\x00%d\x00" % (len(codes) - 1)

    s = re.sub(r"(`+)(.+?)\1", keep, s)
    s = esc_text(s)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)",
               lambda m: '<img src="%s" alt="%s" loading="lazy">' % (fix_href(m.group(2)), m.group(1)), s)

    def link(m):
        href = fix_href(m.group(2))
        ext = href.startswith("http")
        return '<a href="%s"%s>%s</a>' % (href, ' rel="noopener"' if ext else "", m.group(1))

    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", s)
    s = re.sub(r"(?<![\w])_(?!\s)(.+?)(?<!\s)_(?![\w])", r"<em>\1</em>", s)
    s = re.sub(r"(?<![\"'=(>])(https?://[^\s<)]+)", r'<a href="\1" rel="noopener">\1</a>', s)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], s)


def render_table(rows):
    def cells(r):
        r = r.strip().strip("|")
        return [c.strip() for c in re.split(r"(?<!\\)\|", r)]
    head, aligns = cells(rows[0]), []
    for c in cells(rows[1]):
        aligns.append("center" if c.startswith(":") and c.endswith(":") else
                      "right" if c.endswith(":") else "left" if c.startswith(":") else "")
    def row(cs, tag):
        out = []
        for i, c in enumerate(cs):
            a = aligns[i] if i < len(aligns) and aligns[i] else ""
            out.append("<%s%s>%s</%s>" % (tag, ' style="text-align:%s"' % a if a else "", inline(c), tag))
        return "<tr>" + "".join(out) + "</tr>"
    body = "".join(row(cells(r), "td") for r in rows[2:])
    return ('<div class="table-wrap"><table><thead>%s</thead><tbody>%s</tbody></table></div>'
            % (row(head, "th"), body))


LIST_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")


def render_list(lines):
    """lines: list item lines (with indentation) + continuation lines."""
    items, base = [], None
    for ln in lines:
        m = LIST_RE.match(ln)
        indent = len(ln) - len(ln.lstrip())
        if m and (base is None or indent <= base):
            base = indent if base is None else base
            items.append([m.group(2), [m.group(3)]])
        else:
            items[-1][1].append(ln[base + 2:] if ln[:base + 2].strip() == "" else ln.strip())
    tag = "ol" if items[0][0][0].isdigit() else "ul"
    start = ""
    if tag == "ol" and not items[0][0].startswith("1"):
        start = ' start="%s"' % items[0][0].rstrip(".)")
    out = []
    for _, body in items:
        inner = render_blocks(body, tight=True)
        out.append("<li>" + inner + "</li>")
    return "<%s%s>%s</%s>" % (tag, start, "".join(out), tag)


def render_blocks(lines, tight=False, toc=None):
    out, i, n = [], 0, len(lines)
    para = []

    def flush():
        if para:
            text = inline(" ".join(p.strip() for p in para))
            out.append(text if tight and not out else "<p>" + text + "</p>")
            para.clear()

    while i < n:
        ln = lines[i]
        st = ln.strip()
        if not st:
            flush(); i += 1; continue
        fence = re.match(r"^(\s*)(```+|~~~+)\s*([\w+-]*)", ln)
        if fence:
            flush()
            ind, mark, lang = len(fence.group(1)), fence.group(2), fence.group(3)
            code, i = [], i + 1
            while i < n and not lines[i].strip().startswith(mark):
                code.append(lines[i][ind:] if lines[i][:ind].strip() == "" else lines[i])
                i += 1
            i += 1
            cls = ' class="language-%s"' % lang if lang else ""
            label = '<span class="code-lang">%s</span>' % lang if lang else ""
            out.append('<div class="code">%s<pre><code%s>%s</code></pre></div>'
                       % (label, cls, html.escape("\n".join(code))))
            continue
        h = re.match(r"^(#{1,6})\s+(.*?)\s*#*$", st)
        if h:
            flush()
            lvl, text = len(h.group(1)), h.group(2)
            sid = slugify(re.sub(r"`", "", text))
            out.append('<h%d id="%s"><a class="anchor" href="#%s" aria-hidden="true">#</a>%s</h%d>'
                       % (lvl, sid, sid, inline(text), lvl))
            if toc is not None and lvl in (2, 3):
                toc.append((lvl, sid, re.sub(r"<[^>]+>", "", inline(text))))
            i += 1; continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", st):
            flush(); out.append("<hr>"); i += 1; continue
        if st.startswith("|") and i + 1 < n and re.match(r"^\|?\s*:?-{2,}", lines[i + 1].strip()):
            flush()
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(lines[i]); i += 1
            out.append(render_table(rows)); continue
        if st.startswith(">"):
            flush()
            quote = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            joined = " ".join(quote)
            kind = "warning" if re.match(r"\**(warning|uyarı|dikkat)", joined, re.I) else "note"
            out.append('<div class="callout callout-%s">%s</div>' % (kind, render_blocks(quote)))
            continue
        if LIST_RE.match(ln) and not para:
            items = []
            while i < n:
                cur = lines[i]
                if not cur.strip():
                    nxt = lines[i + 1] if i + 1 < n else ""
                    if nxt.startswith("  ") or LIST_RE.match(nxt):
                        i += 1; continue
                    break
                if items and not LIST_RE.match(cur) and not cur.startswith(" "):
                    break
                items.append(cur); i += 1
            out.append(render_list(items)); continue
        if re.match(r"^<(/?)([a-zA-Z][\w-]*)", st) and not re.match(r"^<" + INLINE_TAGS + r"\b", st):
            flush()
            block = []
            while i < n and lines[i].strip():
                block.append(lines[i]); i += 1
            raw = "\n".join(block)
            raw = re.sub(r'(src|href)="([^"]+)"', lambda m: '%s="%s"' % (m.group(1), fix_href(m.group(2))), raw)
            out.append('<div class="raw">%s</div>' % raw)
            continue
        para.append(ln); i += 1
    flush()
    return "\n".join(out)


def parse_mdx(path):
    text = path.read_text(encoding="utf-8")
    meta = {}
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip().strip('"').strip("'")
        text = text[m.end():]
    text = re.sub(r"^\s*(import|export)\s.*$", "", text, flags=re.M)  # MDX statements
    text = re.sub(r"\{/\*.*?\*/\}", "", text, flags=re.S)             # MDX comments
    toc = []
    body = render_blocks(text.splitlines(), toc=toc)
    plain = re.sub(r'<a class="anchor"[^>]*>#</a>', "", body)
    plain = re.sub(r"<[^>]+>", " ", plain)
    plain = re.sub(r"\s+", " ", html.unescape(plain)).strip()
    return meta, body, toc, plain


# ---------------------------------------------------------------- layout

ICON_SUN = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>'
ICON_MOON = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>'
ICON_MENU = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>'
ICON_GH = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2.1c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.9 1.3 1.9 1.3 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17 4.7 18 5 18 5c.7 1.7.3 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .5z"/></svg>'
ICON_SEARCH = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>'


def page_html(loc, cfg, page, meta, body, toc, nav, groups):
    t = UI[loc]
    e = html.escape
    title = meta.get("title", page)
    desc = meta.get("description", cfg.get("description", ""))
    fname = page + ".html"
    url = "%s/%s/%s" % (SITE, loc, "" if page == "index" else fname)
    alt = {l: "%s/%s/%s" % (SITE, l, "" if page == "index" else fname) for l in LOCALES}

    side = []
    for g in groups:
        side.append('<div class="nav-group"><p class="nav-title">%s</p><ul>' % e(g["group"]))
        for p in g["pages"]:
            slug = p["slug"]
            cur = ' aria-current="page" class="active"' if slug == page else ""
            side.append('<li><a href="%s"%s>%s</a></li>'
                        % ("./" if slug == "index" else slug + ".html", cur, e(p["title"])))
        side.append("</ul></div>")

    toc_html = ""
    if toc:
        toc_html = "".join('<li class="toc-l%d"><a href="#%s">%s</a></li>' % (lvl, sid, e(txt))
                           for lvl, sid, txt in toc)

    idx = [p["slug"] for p in nav].index(page)
    prev_ = nav[idx - 1] if idx > 0 else None
    next_ = nav[idx + 1] if idx + 1 < len(nav) else None

    def pn(p, label, cls):
        if not p:
            return "<span></span>"
        href = "./" if p["slug"] == "index" else p["slug"] + ".html"
        return '<a class="pn %s" href="%s"><span>%s</span><strong>%s</strong></a>' % (cls, href, label, e(p["title"]))

    lang_links = "".join(
        '<a href="../%s/%s" hreflang="%s" lang="%s"%s>%s</a>'
        % (l, "" if page == "index" else fname, l, l, ' aria-current="true" class="active"' if l == loc else "", l.upper())
        for l in LOCALES)
    hreflang = "".join('<link rel="alternate" hreflang="%s" href="%s">' % (l, u) for l, u in alt.items())
    jsonld = json.dumps({"@context": "https://schema.org", "@type": "TechArticle", "headline": title,
                         "description": desc, "inLanguage": loc, "url": url,
                         "isPartOf": {"@type": "WebSite", "name": cfg.get("name", "MyNeS"), "url": SITE + "/"}},
                        ensure_ascii=False)
    full_title = "%s · %s" % (title, "MyNeS Docs") if page != "index" else "MyNeS Docs — %s" % title

    return f"""<!doctype html>
<html lang="{loc}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(full_title)}</title>
<meta name="description" content="{e(desc)}">
<link rel="canonical" href="{url}">
{hreflang}<link rel="alternate" hreflang="x-default" href="{alt['en']}">
<meta property="og:type" content="article">
<meta property="og:title" content="{e(title)}">
<meta property="og:description" content="{e(desc)}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}/assets/feature-graphic.png">
<meta property="og:locale" content="{'tr_TR' if loc == 'tr' else 'en_US'}">
<meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#2f6bff">
<link rel="icon" href="../assets/icon.png">
<link rel="stylesheet" href="../assets/docs/docs.css">
<script>try{{var t=localStorage.getItem('mynes-docs-theme');if(t)document.documentElement.dataset.theme=t}}catch(e){{}}</script>
<script type="application/ld+json">{jsonld}</script>
</head>
<body data-locale="{loc}" data-copy="{e(t['copy'])}" data-copied="{e(t['copied'])}" data-noresults="{e(t['noresults'])}">
<a class="skip" href="#content">Skip to content</a>
<header class="topbar">
  <button class="icon-btn menu-btn" type="button" aria-label="{e(t['menu'])}" aria-controls="sidebar" aria-expanded="false">{ICON_MENU}</button>
  <a class="brand" href="./"><img src="../assets/logo.svg" alt="" width="28" height="28"><span>MyNeS <em>{e(t['docs'])}</em></span></a>
  <div class="search">
    <label class="search-box">{ICON_SEARCH}<input type="search" id="search" placeholder="{e(t['search'])}" aria-label="{e(t['search'])}" autocomplete="off"></label>
    <ul class="search-results" id="search-results" role="listbox" hidden></ul>
  </div>
  <nav class="top-links">
    <a class="hide-sm" href="../">{e(t['home'])}</a>
    <a class="icon-btn" href="{REPO}" rel="noopener" aria-label="GitHub">{ICON_GH}</a>
    <span class="lang">{lang_links}</span>
    <button class="icon-btn theme-btn" type="button" aria-label="{e(t['theme'])}"><span class="i-sun">{ICON_SUN}</span><span class="i-moon">{ICON_MOON}</span></button>
  </nav>
</header>
<div class="overlay" hidden></div>
<div class="layout">
  <aside class="sidebar" id="sidebar">
    <nav aria-label="Docs">{''.join(side)}
      <div class="nav-group nav-extra"><ul><li><a href="../">{e(t['home'])}</a></li><li><a href="{REPO}" rel="noopener">GitHub</a></li></ul></div>
    </nav>
  </aside>
  <main id="content" class="content">
    <article class="prose">
      <h1>{e(title)}</h1>
      <p class="lead">{e(desc)}</p>
      {('<details class="toc-mobile"><summary>' + e(t['toc']) + '</summary><ul>' + toc_html + '</ul></details>') if toc_html else ''}
{body}
    </article>
    <nav class="prevnext">{pn(prev_, t['prev'], 'prev')}{pn(next_, t['next'], 'next')}</nav>
    <footer class="foot"><a href="{REPO}/edit/main/docs/{loc}/{page}.mdx" rel="noopener">{e(t['edit'])}</a><span>MIT · MyNeS</span></footer>
  </main>
  <aside class="toc">{('<p class="nav-title">' + e(t['toc']) + '</p><ul>' + toc_html + '</ul>') if toc_html else ''}</aside>
</div>
<script src="../assets/docs/docs.js" defer></script>
</body>
</html>
"""


def main():
    cfg = json.loads((ROOT / "docs.json").read_text(encoding="utf-8"))
    sitemap = []
    for loc in LOCALES:
        groups = []
        for g in cfg["sidebar"][loc]:
            pages = []
            for p in g["pages"]:
                slug = p["href"].strip("/") or "index"
                pages.append({"title": p["title"], "slug": slug})
            groups.append({"group": g["group"], "pages": pages})
        nav = [p for g in groups for p in g["pages"]]
        index = []
        for p in nav:
            src = DOCS / loc / (p["slug"] + ".mdx")
            meta, body, toc, plain = parse_mdx(src)
            meta.setdefault("title", p["title"])
            out = DOCS / loc / (p["slug"] + ".html")
            out.write_text(page_html(loc, cfg, p["slug"], meta, body, toc, nav, groups), encoding="utf-8")
            href = "./" if p["slug"] == "index" else p["slug"] + ".html"
            index.append({"t": meta["title"], "u": href, "d": meta.get("description", ""),
                          "h": [[sid, txt] for _, sid, txt in toc], "x": plain[:6000]})
            sitemap.append("%s/%s/%s" % (SITE, loc, "" if p["slug"] == "index" else p["slug"] + ".html"))
            print("wrote", out.relative_to(ROOT))
        (DOCS / loc / "search.json").write_text(json.dumps(index, ensure_ascii=False, separators=(",", ":")),
                                                encoding="utf-8")
    sm = DOCS / "sitemap.xml"
    xml = sm.read_text(encoding="utf-8")
    block = "  <!-- docs:start (generated by scripts/build_docs_html.py) -->\n" + "".join(
        "  <url>\n    <loc>%s</loc>\n    <changefreq>monthly</changefreq>\n    <priority>0.7</priority>\n  </url>\n" % u
        for u in sitemap) + "  <!-- docs:end -->\n"
    if "<!-- docs:start" in xml:
        xml = re.sub(r"  <!-- docs:start.*?<!-- docs:end -->\n", lambda m: block, xml, flags=re.S)
    else:
        xml = xml.replace("</urlset>", block + "</urlset>")
    sm.write_text(xml, encoding="utf-8")


if __name__ == "__main__":
    main()
