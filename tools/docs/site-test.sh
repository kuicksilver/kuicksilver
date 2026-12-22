#!/usr/bin/env bash
# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
# Tests of tools/docs/site.py on fixtures (no Gradle, no network): guide rendering and link rewriting, the version merge
# and the choice of latest/, and the link check, with negative controls. Needs the markdown-it-py of
# tools/docs/requirements.txt (DOCS_PYTHON, as for tools/docs/site.sh).   Usage: bash tools/docs/site-test.sh
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
py="${DOCS_PYTHON:-$HOME/.kuicksilver-tools/markdown-it/bin/python}"
[ -x "$py" ] || { echo "site-test.sh: $py not found (tools/docs/site.sh says how to install it)" >&2; exit 2; }
site=(env "$py" -I tools/docs/site.py)
tmp="$(mktemp -d)"; [ -n "${SITE_TEST_KEEP:-}" ] && echo "site-test.sh: keeping $tmp" || trap 'rm -rf "$tmp"' EXIT
fails=0
pubv="$(grep -v '^#' tools/docs/published-version)"   # the version dev's pages tell a reader to install
had_cache=$([ -d tools/docs/__pycache__ ] && echo 1)   # this test writes none (python -B, dont_write_bytecode)
pass() { echo "ok   $1"; }
fail() { echo "FAIL $1${2:+: $2}"; fails=$((fails + 1)); }

# fixtures: a repository with two guide pages and a Dokka-like API directory
repo="$tmp/repo"; mkdir -p "$repo/docs/guide" "$repo/samples/demo" "$tmp/api/mod"
printf '# Readme\n' > "$repo/README.md"
cat > "$repo/docs/guide/quic.md" <<'EOF'
<!--
Copyright 2026 The Kuicksilver Authors
SPDX-License-Identifier: Apache-2.0
-->

# QUIC with `Kuicksilver`

See [TLS](tls.md#trust-on-first-use), [the readme](../../README.md), [the sample](../../samples/demo) and
[below](#limits-and-pipes).

## Limits and pipes

## Content

| Option | Value |
|---|---|
| `a \| b` | 1 |

- [ ] not done
- [x] done

```kotlin
// guide:quic:sample-marker
val shownToo = 1
    // guide:quic:nested-marker (a note)
```

Prose that mentions // guide:quic:prose-marker stays.

## Markup <b>in</b> a `heading` & more

### A third level

```
<b>no language</b> = plain text
```

```sh
export A="x" # a comment
```
EOF
cat > "$repo/docs/guide/tls.md" <<'EOF'
# TLS

## Trust on first use

Back to [QUIC](quic.md).
EOF
# a page without h2 and with a very long title
long="$(printf 'A very long title %.0s' 1 2 3 4 5 6 7 8 9 10 11 12)"; long="${long% }"
printf '# %s\n\nNo second-level heading here.\n' "$long" > "$repo/docs/guide/notes.md"
cat > "$repo/docs/guide/nav.toml" <<'EOF'
# the sidebar groups
[[group]]
title = "Protocols"
pages = ["quic", "tls"]

[[group]]
title = "Reference & <more>"
pages = ["notes"]
EOF
printf '<html><body><a href="mod/index.html">mod</a></body></html>\n' > "$tmp/api/index.html"
printf '<html><body><a href="missing--root--.html">param</a></body></html>\n' > "$tmp/api/mod/index.html"
mkdir -p "$tmp/api/mod/-codec"   # a page in Dokka's layout: its header bar with the theme and search controls
printf '<html><head></head><body><header class="navigation" id="navigation-wrapper"><a href="../../index.html">Kuicksilver</a><div class="navigation-controls"><button>Switch theme</button></div></header></body></html>\n' > "$tmp/api/mod/-codec/index.html"

build() { "${site[@]}" build --version "$1" --ref "$2" --api "$tmp/api" --guide "$repo/docs/guide" --out "$3" --date 2026-01-02T03:04:05Z 2>/dev/null; }

# guide rendering
out="$tmp/out"
if build 0.3.0 v0.3.0 "$out"; then pass "build 0.3.0"; else fail "build 0.3.0"; fi
q="$out/0.3.0/guide/quic.html"
grep -q 'href="tls.html#trust-on-first-use"' "$q" && pass "guide link to a guide page becomes .html" || fail "guide link rewrite"
grep -q 'href="https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/README.md"' "$q" && pass "repository file link goes to the tag" || fail "repository file link"
grep -q 'href="https://github.com/kuicksilver/kuicksilver/tree/v0.3.0/samples/demo"' "$q" && pass "repository directory link uses tree" || fail "repository directory link"
grep -q '<h2 id="limits-and-pipes">' "$q" && pass "GitHub heading anchors" || fail "heading anchors"
grep -q '<code>a | b</code>' "$q" && pass "escaped pipe in a table cell" || fail "table pipe"
grep -q 'guide:quic:sample-marker\|guide:quic:nested-marker' "$q" && fail "guide-sync marker lines left in a code block" || pass "guide-sync marker lines are not rendered"
grep -q '<span class="tok-k">val</span> shownToo = <span class="tok-n">1</span>' "$q" && pass "the code around a marker stays (highlighted)" || fail "code around a marker"
grep -q 'guide:quic:prose-marker' "$q" && pass "negative control: a marker-like text in prose stays" || fail "prose marker text dropped"
grep -q '<input type="checkbox" disabled checked> done' "$q" && grep -q '<input type="checkbox" disabled> not done' "$q" \
  && pass "task list items" || fail "task list"
grep -q 'Copyright 2026' "$q" && fail "licence comment is dropped" || pass "licence comment is dropped"
grep -q '<title>QUIC with Kuicksilver - Kuicksilver 0.3.0</title>' "$q" && pass "page title from the h1" || fail "page title"
[ -f "$out/0.3.0/api/mod/index.html" ] && pass "API copied under <version>/api" || fail "API copy"
grep -q '<body><div class="ksl-head"><header><a class="name" href="../../../../index.html">Kuicksilver</a><span class="version"><span>0.3.0</span><script defer src="../../../../versions.js" data-root="../../../../" data-version="0.3.0" data-page="api/mod/-codec/index.html"></script></span><nav class="site" aria-label="Site"><a href="../../../guide/index.html">Guide</a><a href="../../../api/index.html" aria-current="true">API</a><a href="https://github.com/kuicksilver/kuicksilver">GitHub</a></nav></header></div><header class="navigation"' "$out/0.3.0/api/mod/-codec/index.html" \
  && grep -q '<div class="ksl-head"><header><a class="name" href="../../index.html">.*data-page="api/index.html"></script></span>.*<a href="../guide/index.html">Guide</a>.*</header></div><a href="mod/index.html">' "$out/0.3.0/api/index.html" \
  && [ "$(grep -o 'class="ksl-head"' "$out/0.3.0/api/mod/-codec/index.html" | wc -l | tr -d ' ')" = 1 ] \
  && pass "API pages have the site's header, above Dokka's own bar, once" || fail "API header"
if "${site[@]}" check "$out" >/dev/null 2>&1; then pass "check passes (broken link inside the API is not counted)"; else fail "check of a good site"; fi

# page structure: grouped sidebar from nav.toml, table of contents, previous / next, heading links, highlighting
g="$out/0.3.0/guide"
nav_of() { sed -n 's/.*\(<nav class="pages".*<\/nav>\)<main.*/\1/p' "$1"; }
nq="$(nav_of "$q")"
case "$nq" in *'<span class="group" id="navgroup-1">Protocols</span><ul aria-labelledby="navgroup-1"><li><a href="quic.html" aria-current="page">QUIC with Kuicksilver</a></li><li><a href="tls.html">TLS</a></li></ul><span class="group" id="navgroup-2">Reference &amp; &lt;more&gt;</span>'*)
  pass "sidebar: the groups and order of nav.toml, the current page marked, titles escaped" ;; *) fail "sidebar groups" "$nq" ;; esac
grep -q '<aside class="toc"><nav aria-labelledby="toc-title">.*<li class="h2"><a href="#limits-and-pipes">Limits and pipes</a></li>.*<li class="h3"><a href="#a-third-level">A third level</a></li>' "$q" \
  && pass "table of contents from h2 and h3" || fail "table of contents"
grep -q '<li class="h2"><a href="#markup-in-a-heading--more">Markup in a heading &amp; more</a></li>' "$q" \
  && ! grep -q '<aside class="toc">.*<b>in</b>' "$q" && pass "attack: HTML in a heading stays out of the table of contents (text, escaped)" \
  || fail "attack: HTML in a heading" "$(grep -o '<aside class="toc">.*</aside>' "$q")"
! grep -q '<aside class="toc"' "$g/tls.html" && ! grep -q '<aside class="toc"' "$g/notes.html" \
  && pass "attack: no table of contents on a page with fewer than two headings (none at all on notes)" || fail "toc on a short page"
grep -q '<a rel="prev" href="index.html"><span>Previous</span>Overview</a><a rel="next" href="tls.html"><span>Next</span>TLS</a>' "$q" \
  && grep -q "<a rel=\"prev\" href=\"tls.html\"><span>Previous</span>TLS</a></nav>" "$g/notes.html" && ! grep -q 'rel="next"' "$g/notes.html" \
  && grep -q '<a rel="next" href="quic.html">' "$g/index.html" && ! grep -q 'rel="prev"' "$g/index.html" \
  && pass "previous / next links follow nav.toml across groups, none past either end" || fail "previous / next"
grep -q '<h2 id="limits-and-pipes">Limits and pipes <a class="anchor" href="#limits-and-pipes" aria-label="Link to this section">#</a></h2>' "$q" \
  && pass "a # link on every heading" || fail "heading links"
grep -q "<title>$long - Kuicksilver 0.3.0</title>" "$g/notes.html" && grep -q "<h1 id=\"[a-z-]*\">$long</h1>" "$g/notes.html" \
  && pass "attack: a very long title is kept whole (title, h1, sidebar)" || fail "long title"
grep -q '<pre><code>&lt;b&gt;no language&lt;/b&gt; = plain text' "$q" && pass "attack: a code block without a language is plain escaped text" \
  || fail "code block without a language"
grep -q '<span class="tok-k">export</span> A=<span class="tok-s">&quot;x&quot;</span> <span class="tok-c"># a comment</span>\|<span class="tok-k">export</span> A=<span class="tok-s">"x"</span> <span class="tok-c"># a comment</span>' "$q" \
  && pass "sh highlighting: keyword, string, comment" || fail "sh highlighting" "$(grep -A1 'language-sh' "$q")"
grep -q '<h2 id="protocols">Protocols</h2>' "$g/index.html" && grep -q '<h2 id="reference-">Reference &amp; &lt;more&gt;</h2>' "$g/index.html" \
  && grep -q 'kuicksilver-bom:0.3.0' "$g/index.html" && ! grep -q '<p class="first">' "$g/index.html" \
  && pass "the guide index lists the pages by group, with the release's dependency block (no quick links the guide lacks)" || fail "guide index groups"

# versions: earlier ones are kept, latest/ is the newest final release
mkdir -p "$out/0.2.1/guide" "$out/0.2.1/api"
printf '<html><body>0.2.1</body></html>\n' | tee "$out/0.2.1/guide/index.html" > "$out/0.2.1/api/index.html"
build 0.4.0-rc1 v0.4.0-rc1 "$out"
build 0.5.0-SNAPSHOT main "$out"
[ -f "$out/0.2.1/guide/index.html" ] && [ -f "$out/0.3.0/guide/quic.html" ] && pass "earlier versions kept" || fail "earlier versions kept"
grep -q 'Kuicksilver 0.3.0 guide' "$out/latest/guide/index.html" && pass "latest is the newest final release (not a newer rc, not a snapshot)" \
  || fail "latest choice" "$(grep -o 'Kuicksilver [^ ]* guide' "$out/latest/guide/index.html")"
grep -q 'href="0.2.1/api/index.html"' "$out/index.html" && grep -q 'href="0.5.0-SNAPSHOT/guide/index.html"' "$out/index.html" \
  && pass "landing lists every version" || fail "landing versions"
grep -q 'href="https://github.com/kuicksilver/kuicksilver/blob/main/README.md"' "$out/0.5.0-SNAPSHOT/guide/quic.html" \
  && pass "a snapshot links to main" || fail "snapshot ref"
# every version directory and latest/ has an index page that leads to its guide (an old version too)
ok=1; for d in 0.2.1 0.3.0 0.4.0-rc1 0.5.0-SNAPSHOT latest; do
  grep -q '<meta http-equiv="refresh" content="0; url=guide/index.html">' "$out/$d/index.html" 2>/dev/null || ok=0; done
[ $ok = 1 ] && pass "every version directory and latest/ has an index.html leading to its guide" || fail "version index pages"
# the landing page: install lines of latest, the state in words, a version table with labelled columns; a guide page the
# version lacks is linked in the development build, or on GitHub
l="$out/index.html"
grep -q 'kuicksilver-bom:0.3.0&quot;\|kuicksilver-bom:0.3.0"' "$l" && grep -q '<strong>Version 0.3.0 is experimental. Do not use it in production yet.</strong>' "$l" \
  && grep -q '<th scope="col">Version</th><th scope="col">Status</th><th scope="col">Date</th><th scope="col">Documentation</th>' "$l" \
  && grep -q '<th scope="row"><a href="0.3.0/index.html">0.3.0</a></th><td><span class="badge final">final</span> <span class="badge latest">latest</span></td><td>2026-01-02</td>' "$l" \
  && grep -q '<a href="0.4.0-rc1/index.html">0.4.0-rc1</a></th><td><span class="badge prerelease">prerelease</span></td>' "$l" \
  && grep -q '<a href="0.5.0-SNAPSHOT/index.html">0.5.0-SNAPSHOT</a></th><td><span class="badge snapshot">snapshot</span></td>' "$l" \
  && grep -q 'A newer prerelease, <a href="0.4.0-rc1/index.html">0.4.0-rc1</a>' "$l" \
  && grep -q 'href="latest/guide/quic.html"' "$l" && ! grep -q 'href="https://github.com/kuicksilver/kuicksilver/blob/main/docs/guide/quic.md' "$l" \
  && grep -q 'href="https://github.com/kuicksilver/kuicksilver/blob/main/docs/guide/android.md">Android</a>' "$l" && ! grep -q '@[A-Z]*@' "$l" "$out/ru/index.html" "$out/zh/index.html" \
  && [ "$(grep -o '<section>' "$l" | wc -l | tr -d ' ')" = 5 ] && grep -q '<h1>QUIC and HTTP/3 for Kotlin Multiplatform</h1>' "$l" \
  && (for p in "$l" "$out/ru/index.html" "$out/zh/index.html"; do grep -q '<nav class="lang" aria-label="Language">.*</nav></header>' "$p" || exit 1; done) \
  && pass "landing: BOM of the newest final release, its state, labelled version table with dates, the newer rc named, guide links to the site or to GitHub, no placeholder left" \
  || fail "landing page content"
# "Get started" in the header: where the version has the quickstart, current on that page (and "Guide" not)
sq="$tmp/startrepo"; mkdir -p "$sq/docs"; cp -R "$repo/docs/guide" "$sq/docs/guide"; printf '# Quickstart\n\nText.\n\n```text\nHello\n```\n' > "$sq/docs/guide/quickstart.md"
printf '[[group]]\ntitle = "Start"\npages = ["quickstart"]\n' > "$tmp/startnav"; cat "$repo/docs/guide/nav.toml" >> "$tmp/startnav"; mv "$tmp/startnav" "$sq/docs/guide/nav.toml"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$sq/docs/guide" --out "$tmp/startout" 2>/dev/null; sg="$tmp/startout/0.3.0/guide"
grep -q '<!--ksl:start--><a href="../guide/quickstart.html" aria-current="true">Get started</a><!--/ksl:start--><a href="../guide/index.html">Guide</a>' "$sg/quickstart.html" \
  && grep -q '<!--ksl:start--><a href="../guide/quickstart.html">Get started</a><!--/ksl:start--><a href="../guide/index.html" aria-current="true">Guide</a>' "$sg/tls.html" \
  && grep -q '<!--ksl:start--><!--/ksl:start-->' "$q" && grep -q 'aria-label="Site"><a href="latest/guide/quickstart.html">Get started</a>' "$tmp/startout/index.html" \
  && pass "header: Get started where the version has the quickstart, current on it alone; nothing where it has none" || fail "header Get started"
# the landing pages' quickstart: while the newest release has the one from before both programs ran on one page, the
# development build's, in the header too; its block names what can be installed. A release that has the new one takes over
nq="$tmp/newquick"; cp -R "$sq" "$nq"
printf '\n## 4. Run the client\n\n```kotlin\n"io.kuicksilver:kuicksilver-bom:0.0.1"\n```\n' >> "$nq/docs/guide/quickstart.md"
quick_at() { # <directory both links of every landing page must name>
  local p up; for p in index.html ru/index.html zh/index.html; do up=; [ "$p" = index.html ] || up=../
    [ "$(grep -o 'href="[^"]*guide/quickstart.html[^"]*"' "$tmp/quickout/$p" | sort | uniq -c | tr -s ' ')" = " 2 href=\"$up$1/guide/quickstart.html\"" ] || return 1; done
}
"${site[@]}" build --version 0.0.2-rc1 --ref v0.0.2-rc1 --api "$tmp/api" --guide "$sq/docs/guide" --out "$tmp/quickout" 2>/dev/null
dev_quick() { "${site[@]}" build --version 0.0.2-SNAPSHOT --ref main --api "$tmp/api" --guide "$1/docs/guide" --out "$tmp/quickout" \
    --dir dev --snapshot 0123456789abcdef0123456789abcdef01234567 --snapshot-date 2026-11-18T09:00:00Z 2>/dev/null; }
quick_at latest && dev_quick "$sq" && quick_at latest && dev_quick "$nq" \
  && quick_at dev && grep -q "kuicksilver-bom:$pubv\"" "$tmp/quickout/dev/guide/quickstart.html" && grep -q 'href="../guide/quickstart.html" aria-current="true">Get started' "$tmp/quickout/latest/guide/quickstart.html" \
  && "${site[@]}" build --version 0.0.2 --ref v0.0.2 --api "$tmp/api" --guide "$nq/docs/guide" --out "$tmp/quickout" 2>/dev/null \
  && quick_at latest && "${site[@]}" check "$tmp/quickout" >/dev/null 2>&1 \
  && pass "landing: the development build's quickstart while it alone has the new one, the release's once it has it too" || fail "landing quickstart" "$(grep -o 'href="[^"]*guide/quickstart.html[^"]*"' "$tmp/quickout/index.html")"
"$py" -I -B -c '
import importlib.util
spec = importlib.util.spec_from_file_location("s", "tools/docs/site.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
import re
for page, section in m.LANDING_NEEDS.items():
    heads = re.findall(r"^#{2,3} (.+)$", open(f"docs/guide/{page}.md", encoding="utf-8").read(), re.M)
    assert section in [m.slug(h) for h in heads], (page, section, heads)
' && pass "landing: the section a landing link asks for is in the page of this tree" || fail "LANDING_NEEDS names a section the page lacks"
# the landing page's facts: every RFC it names is in the README's feature table, every result in docs/spec/interop.md, and
# the quickstart's own block names a version that resolves (the published one, or the final release that is being made)
facts() { "$py" -I -B -c '
import re, sys
home, readme, interop, quick = (open(f, encoding="utf-8").read() for f in sys.argv[1:5]); pubv = sys.argv[5]
table = re.search(r"^## Features\n(.*?)^## ", readme, re.S | re.M).group(1)
body = home.split("-->", 1)[1]
rfcs = {n for m in re.finditer(r"RFC (\d+(?:, \d+)*)", body) for n in m.group(1).split(", ")}
bad = [f"RFC {n}" for n in sorted(rfcs) if n not in table]
found = re.findall(r"(\d+) of (\d+) (?:cases|tests)", body)
bad += [f"{a} of {b}" for a, b in found if f"{a} / {b}" not in interop and f"{a} of the {b} cells" not in interop]
bad += [] if len(rfcs) > 5 and len(found) == 3 else ["the page has other facts than this test reads"]
v = re.search(r"kuicksilver-bom:([\w.-]+)", quick).group(1)
bad += [] if v == pubv or re.fullmatch(r"\d+\.\d+\.\d+", v) and v not in quick.replace(v, "", 1) and pubv.split("-")[0] == v else [f"quickstart: {v}, published {pubv}"]
print("; ".join(bad)); sys.exit(bool(bad))' "$@"; }
if f="$(facts docs/site/home.html README.md docs/spec/interop.md docs/guide/quickstart.md "$pubv")"; then pass "landing facts: RFCs as in the README, results as in docs/spec/interop.md, the quickstart's version resolves"
else fail "landing facts" "$f"; fi
sed 's/146 of 146/147 of 147/' docs/site/home.html > "$tmp/home-neg.html"
if facts "$tmp/home-neg.html" README.md docs/spec/interop.md docs/guide/quickstart.md "$pubv" >/dev/null; then fail "negative_landingFacts: a result interop.md lacks passed"; else pass "negative_landingFacts: a result interop.md lacks is refused"; fi
# the version switcher: every version, the same page where it has one, else its index; the current one marked
sw="$(sed -n 's/.*<!--ksl:versions-->\(.*\)<!--\/ksl:versions-->.*/\1/p' "$q")"
case "$sw" in *'<li><a href="../../0.5.0-SNAPSHOT/guide/quic.html"><span>0.5.0-SNAPSHOT</span>'*'<li><a href="../../0.4.0-rc1/guide/quic.html"><span>0.4.0-rc1</span>'*'<li><a href="../../0.3.0/guide/quic.html" aria-current="true"><span>0.3.0</span>'*'<li><a href="../../0.2.1/index.html"><span>0.2.1</span>'*'<li class="all"><a href="../../index.html">All versions</a></li>'*)
  pass "switcher: newest first, the same page where it exists, else the version's index, current marked" ;; *) fail "switcher" "$sw" ;; esac
grep -q '<!--ksl:versions--><details class="versions"><summary><span class="sr">Version </span>0.4.0-rc1 <span class="badge prerelease">prerelease</span></summary>' "$out/0.4.0-rc1/guide/tls.html" \
  && pass "switcher: an older build's pages learn of a newer version, and say what they are" || fail "switcher in another version"
grep -q '<details class="versions"><summary><span class="sr">Version </span>0.3.0 <span class="badge final">final</span> <span class="badge latest">latest</span></summary><ul><li class="group"><span class="group-label" aria-hidden="true">Development builds</span><ul role="group" aria-label="Development builds"><li><a href="0.5.0-SNAPSHOT/index.html">' "$l" \
  && pass "switcher on the landing page names the newest version and links each version's index" || fail "landing switcher"
grep -q '<summary><span class="sr">Version </span>0.3.0 <span class="badge final">final</span> <span class="badge latest">latest</span></summary>' "$out/latest/guide/quic.html" && grep -q 'href="../../0.4.0-rc1/guide/quic.html"' "$out/latest/guide/quic.html" \
  && pass "latest/ pages switch versions like the version they copy" || fail "latest switcher"
# the shared header: one layout on every page
for f in "$q" "$out/0.3.0/guide/index.html" "$l"; do
  grep -q '<a class="skip" href="#content">Skip to content</a>' "$f" && grep -q '<main id="content"' "$f" \
    && grep -q '<nav class="site" aria-label="Site">' "$f" && grep -q '>GitHub</a></nav>' "$f" \
    && grep -q '<div class="search" id="ksl-search" role="search"' "$f" || { fail "shared header on $f"; continue; }
done
pass "shared header (skip link, site nav with GitHub, search box) on guide, guide index and landing"
[ "$(grep -c '<script' "$q")" = 2 ] && [ "$(grep -c '</script>' "$q")" = 2 ] && ! grep -q '<script src' "$q" \
  && "$py" -I -B -c '
import importlib.util
spec = importlib.util.spec_from_file_location("s", "tools/docs/site.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
for s in (m.SCRIPT, m.HEAD_SCRIPT): assert "</script" not in s.lower() and "<!--" not in s and "http" not in s
' && pass "two inline scripts per page (one before the first paint), nothing loaded by URL, no end tag, comment or URL inside it" || fail "page script"
grep -qF 'if (s && (!sections || every(t))) hits.push({ s: s + (every(t) ? 10.5 : 0.5), u: p.u' "$q" \
  && pass "search: a page whose title has every term comes before the sections; any other only when none of its sections matched" || fail "search page first"
"$py" -I -B -c '
import importlib.util, re
spec = importlib.util.spec_from_file_location("s", "tools/docs/site.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
# the sidebar closed on a phone opens again when the window grows (its summary is hidden there)
assert re.search(r"narrow\.addEventListener\(\"change\", follow\)", m.SCRIPT) and "side.open = !e.matches" in m.SCRIPT
assert "details:not([open]) > summary { display: list-item" in m.STYLE
assert "details::details-content { content-visibility: visible; }" in m.STYLE and "<details class=\"sidebar\"><summary>" in open("tools/docs/site.py").read()
assert not re.search("[\u2190-\u21ff]", m.STYLE), "an arrow typed as an icon"
assert "<p>\N{LOCK}</p>" != m.lock_icon("<p>\N{LOCK}</p>")
md = __import__("markdown_it").MarkdownIt("commonmark").enable("table")
def table(*heads): t = md.parse("|" + "|".join(heads) + "|\n" + "|---" * len(heads) + "|\n" + "| x " * len(heads) + "|\n"); m.label_cells(t); return md.renderer.render(t, md.options, {})
o = table("Option", "Type", "Default", "Since", "Status", "S", "Description")
assert "<table class=\"cards options\" role=\"table\">" in o and "<td role=\"cell\" data-label=\"Description:\">" in o and o.count("role=\"row\"") == 2, o
assert "options" not in table("A", "B", "C", "D", "E", "F", "Text")
assert not re.search(r"font:(?!\s*inherit\s*;)[^;]*\binherit\b", m.STYLE), "a font shorthand with inherit is invalid CSS"
' && pass "sidebar: closed in the page, shown on a wide window without the script, reopened above 760px; an option table lays its description out below; no typed arrow; no invalid font shorthand" || fail "sidebar resize or CSS"
grep -q '<input id="ksl-q" type="search" [^>]*role="combobox" aria-autocomplete="list" aria-controls="ksl-results" aria-expanded="false">' "$q" \
  && pass "search input is a combobox (aria-expanded is valid on it)" || fail "search combobox"
grep -q 'Python 3.11' tools/docs/site.sh && pass "site.sh names the Python it needs (tomllib)" || fail "site.sh Python note"
# the search index: one per version, guide pages with title, headings and first paragraph
idx() { python3 -I -c 'import json,sys; t=open(sys.argv[1],encoding="utf-8").read(); p="window.kslSearchIndex = "; assert t.startswith(p) and t.endswith(";\n"); print(json.dumps({e["u"]: e for e in json.loads(t[len(p):-2])}))' "$1"; }
if si="$(idx "$out/0.3.0/search-index.js")" && python3 -I -c '
import json, sys
d = json.loads(sys.argv[1]); q = d["guide/quic.html"]
assert q["t"] == "QUIC with Kuicksilver" and q["s"] == "guide", q
assert ["limits-and-pipes", "Limits and pipes"] in q["h"] and ["markup-in-a-heading--more", "Markup in a heading & more"] in q["h"], q["h"]
assert ["a-third-level", "A third level"] in q["h"] and q["x"].startswith("See TLS, the readme"), q
assert d["guide/notes.html"]["h"] == [] and "guide/index.html" not in d, sorted(d)
assert not any("#" == h[1][-1:] for e in d.values() for h in e["h"]), "heading link text in the index"
assert q["k"]["content-1"] == "a | b" and q["k"]["markup-in-a-heading--more"] == "heading", q.get("k")
assert not any("shownToo" in v or "no language" in v for v in q["k"].values()), q["k"]   # no code block
' "$si"; then pass "search index: title, h2/h3 with ids, first paragraph, each section's inline code (not code blocks); no index page, no heading-link text"; else fail "search index"; fi
# a version with the verification pages of tools/docs/verify.py gets their link on the landing page; one without does not
mkdir -p "$out/0.3.0/verify"
printf '<html><body><main><h1>How we verify</h1><h2 id="tests">Tests</h2></main></body></html>\n' > "$out/0.3.0/verify/index.html"
"${site[@]}" index "$out" 2>/dev/null
grep -q 'href="latest/verify/index.html"' "$out/index.html" && grep -q 'href="0.3.0/verify/index.html"' "$out/index.html" \
  && ! grep -q 'href="0.2.1/verify/index.html"' "$out/index.html" && [ -f "$out/latest/verify/index.html" ] \
  && "${site[@]}" check "$out" >/dev/null 2>&1 \
  && pass "landing links the verification pages of a version that has them" || fail "landing verification link"
grep -q '<!--ksl:verify--><a href="../verify/index.html">Verification</a><!--/ksl:verify-->' "$q" \
  && grep -q '<!--ksl:verify--><!--/ksl:verify-->' "$out/0.4.0-rc1/guide/quic.html" \
  && pass "guide header: Verification where the version has the pages, nothing where it has none" || fail "guide header verify link"
# a translated page's switcher and verify link speak its language (tools/docs/messages)
cp -R "$out" "$tmp/ru"; mkdir -p "$tmp/ru/0.3.0/ru/verify"
printf '<!DOCTYPE html>\n<html lang="ru">\n<body><!--ksl:versions--><!--/ksl:versions--><!--ksl:verify--><!--/ksl:verify--></body></html>\n' > "$tmp/ru/0.3.0/ru/verify/index.html"
"${site[@]}" index "$tmp/ru" 2>/dev/null; r="$tmp/ru/0.3.0/ru/verify/index.html"
grep -q '<span class="sr">Версия </span>0.3.0' "$r" && grep -q '>Все версии</a>' "$r" && grep -q '<span class="badge final">релиз</span> <span class="badge latest">последняя</span>' "$r" \
  && grep -q '<!--ksl:verify--><a href="../../verify/index.html">Проверка</a>' "$r" && grep -q '>All versions</a>' "$q" \
  && pass "switcher labels, badges and the verify link in the page's language" || fail "translated switcher" "$(cat "$r")"
python3 -I -c '
import json, sys
t = open(sys.argv[1], encoding="utf-8").read(); d = {e["u"]: e for e in json.loads(t[len("window.kslSearchIndex = "):-2])}
v = d["verify/index.html"]
assert v["s"] == "verify" and v["t"] == "How we verify" and v["h"] == [["tests", "Tests"]], v
' "$out/0.3.0/search-index.js" && pass "search index: the How we verify pages too" || fail "search index of the verify pages"
# index is idempotent and the build deterministic
cp -R "$out" "$tmp/again"; "${site[@]}" index "$tmp/again" 2>/dev/null
diff -r "$out" "$tmp/again" > /dev/null && pass "index twice changes nothing" || fail "index is not idempotent" "$(diff -r "$out" "$tmp/again" | head -5)"
build 0.3.0 v0.3.0 "$tmp/det1"; build 0.3.0 v0.3.0 "$tmp/det2"
diff -r "$tmp/det1" "$tmp/det2" > /dev/null && pass "deterministic output" || fail "two builds differ"

# the development snapshot: built into dev/ with a banner on every guide and API page, listed on the landing page
# beside the releases, never latest/; a site with only the snapshot has a landing page too
SHA=0123456789abcdef0123456789abcdef01234567
"${site[@]}" build --version 0.4.0-SNAPSHOT --ref "$SHA" --api "$tmp/api" --guide "$repo/docs/guide" --out "$out" \
  --dir dev --snapshot "$SHA" --snapshot-date 2026-11-18T09:00:00Z 2>/dev/null
grep -q "Development snapshot</strong> of <a href=\"https://github.com/kuicksilver/kuicksilver/commit/$SHA\" title=\"$SHA\"><code>${SHA:0:12}</code></a> (2026-11-18T09:00:00Z), not a release" "$out/dev/guide/quic.html" \
  && grep -q "title=\"$SHA\"><code>${SHA:0:12}</code>" "$out/dev/api/mod/index.html" && grep -q "/blob/$SHA/README.md" "$out/dev/guide/quic.html" \
  && ! grep -q 'class="snapshot"' "$out/0.3.0/guide/quic.html" && [ -f "$out/dev/snapshot.json" ] \
  && grep -q 'href="dev/guide/index.html"' "$out/index.html" && grep -q '<td>development build of <code>main</code></td><td>2026-11-18</td>' "$out/index.html" \
  && grep -q 'Kuicksilver 0.3.0 guide' "$out/latest/guide/index.html" && "${site[@]}" check "$out" >/dev/null 2>&1 \
  && pass "dev: banner on guide and API pages, links at the commit, listed on the landing page, never latest" \
  || fail "dev: banner on guide and API pages, links at the commit, listed on the landing page, never latest"
grep -q '<meta name="robots" content="noindex">' "$out/dev/guide/quic.html" && grep -q '<meta name="robots" content="noindex">' "$out/dev/api/mod/index.html" \
  && ! grep -rq 'name="robots"' "$out/0.3.0" "$out/index.html" \
  && pass "dev: every guide and API page of the snapshot is noindex, no release page is" || fail "dev: noindex"
# tools/docs/dev-guard.sh: an automatic snapshot never rolls /dev/ back; one by hand is what the owner named
OLD=1111111111111111111111111111111111111111
guard() { bash tools/docs/dev-guard.sh "$@" 2>/dev/null; }
[ "$(guard auto "$SHA" "$SHA" - -)" = publish ] && [ "$(guard auto "$SHA" "$SHA" "$OLD" behind)" = publish ] \
  && [ "$(guard auto "$SHA" "$SHA" "$SHA" identical)" = publish ] && [ "$(guard auto "$SHA" "$SHA" "$OLD" -)" = publish ] \
  && [ "$(guard manual "$SHA" "$OLD" "$OLD" ahead)" = publish ] \
  && pass "dev-guard: main's tip over an older or no snapshot publishes; by hand always" || fail "dev-guard: publish cases"
case "$(guard auto "$SHA" "$OLD" - -)" in "skip: $SHA is no longer main's tip"*) r1=ok ;; *) r1=bad ;; esac
case "$(guard auto "$SHA" "$SHA" "$OLD" ahead)" in "skip: the published snapshot $OLD is newer"*) r2=ok ;; *) r2=bad ;; esac
[ "$r1$r2" = okok ] && pass "negative_devRollback: an older commit than main's tip, or than the published snapshot, is skipped" \
  || fail "negative_devRollback" "$r1 $r2"
if guard auto abc "$SHA" - - || guard sometimes "$SHA" "$SHA" - -; then fail "negative_devGuardArguments: accepted"
else pass "negative_devGuardArguments: a short SHA or an unknown mode is refused"; fi
vd="$tmp/verifydev"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$repo/docs/guide" --out "$vd" 2>/dev/null
"${site[@]}" build --version 0.4.0-SNAPSHOT --ref "$SHA" --api "$tmp/api" --guide "$repo/docs/guide" --out "$vd" --dir dev --snapshot "$SHA" 2>/dev/null
mkdir -p "$vd/dev/verify"; printf '<html><body>v</body></html>\n' > "$vd/dev/verify/index.html"; "${site[@]}" index "$vd" 2>/dev/null
grep -q '<a href="dev/verify/index.html">Verification</a>' "$vd/index.html" \
  && ! grep -q 'href="latest/verify/index.html"' "$vd/index.html" && "${site[@]}" check "$vd" >/dev/null 2>&1 \
  && pass "landing: a release without verify pages has no link to them, the row of dev has its own" || fail "landing dev verify link"
mkdir -p "$tmp/devonly"
if "${site[@]}" build --version 0.4.0-SNAPSHOT --ref "$SHA" --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/devonly" \
     --dir dev --snapshot "$SHA" 2>/dev/null && grep -q 'No release has its pages here yet' "$tmp/devonly/index.html" \
     && grep -q "kuicksilver-bom:$pubv\"" "$tmp/devonly/index.html" && ! grep -q 'kuicksilver-bom:0.4.0-SNAPSHOT' "$tmp/devonly/index.html" \
     && grep -q 'depend on <code>0.4.0-SNAPSHOT</code>' "$tmp/devonly/index.html" \
     && grep -q 'href="dev/api/index.html"' "$tmp/devonly/index.html" && grep -q "title=\"$SHA\"><code>${SHA:0:12}</code>" "$tmp/devonly/latest/guide/quic.html" \
     && grep -q 'its artifacts are not on Maven Central' "$tmp/devonly/dev/guide/index.html" && ! grep -q 'kuicksilver-bom:' "$tmp/devonly/dev/guide/index.html" \
     && grep -q '<meta name="robots" content="noindex">' "$tmp/devonly/latest/index.html" "$tmp/devonly/dev/index.html"; then
  pass "dev: a site with only the snapshot: latest/ is dev (noindex), the landing gives the published version and says how to build from source"; else fail "dev: a site with only the snapshot"; fi
# latest/ without a final release: the newest prerelease (rc10 after rc9), else dev, else the newest -SNAPSHOT build
latest_of() { sed -n 's/.*<h1[^>]*>Kuicksilver \([^ ]*\) guide<\/h1>.*/\1/p' "$1/latest/guide/index.html"; }
mkdir -p "$tmp/pre"; build 0.4.0-rc9 v0.4.0-rc9 "$tmp/pre"; build 0.4.0-rc10 v0.4.0-rc10 "$tmp/pre"; build 0.3.9-rc2 v0.3.9-rc2 "$tmp/pre"
"${site[@]}" build --version 0.5.0-SNAPSHOT --ref "$SHA" --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/pre" --dir dev --snapshot "$SHA" 2>/dev/null
order="$(sed -n 's/.*<details class="versions"><summary>.*<\/summary><ul>\(.*\)<\/ul><\/details>.*/\1/p' "$tmp/pre/index.html" | grep -o '<span>[^<]*</span>' | tr -d '\n')"
[ "$(latest_of "$tmp/pre")" = 0.4.0-rc10 ] && grep -q 'Kuicksilver 0.4.0-rc10 is a prerelease (no final release yet); where it is published, Maven Central or GitHub only, is on <a href="https://github.com/kuicksilver/kuicksilver/releases/tag/v0.4.0-rc10">its release page</a>' "$tmp/pre/index.html" \
  && ! grep -q 'rc10[^<]*is on Maven Central' "$tmp/pre/index.html" \
  && grep -q 'kuicksilver-bom:0.4.0-rc10' "$tmp/pre/index.html" \
  && [ "$order" = '<span>dev</span><span>0.4.0-rc10</span>' ] \
  && pass "attack: prereleases only: latest/ is the newest (rc10 after rc9, not before), the switcher lists dev and the newest rc" \
  || fail "prerelease latest" "latest $(latest_of "$tmp/pre"), order $order"
build 0.4.0 v0.4.0 "$tmp/pre"
[ "$(latest_of "$tmp/pre")" = 0.4.0 ] && pass "a final release replaces the prerelease as latest" || fail "final after rc" "$(latest_of "$tmp/pre")"
# the switcher in groups: dev with its commit, the newest rc only while newer than the newest release, every release; an
# older rc's page lists itself under "This page" and links the latest release's same page; the latest has no such link
sw="$(sed -n 's/.*<!--ksl:versions-->\(.*\)<!--\/ksl:versions-->.*/\1/p' "$tmp/pre/0.4.0-rc9/guide/quic.html")"
case "$sw" in '<details class="versions"><summary><span class="sr">Version </span>0.4.0-rc9 <span class="badge prerelease">prerelease</span></summary><ul><li class="group"><span class="group-label" aria-hidden="true">This page</span><ul role="group" aria-label="This page"><li><a href="../../0.4.0-rc9/guide/quic.html" aria-current="true">'*'<li class="group"><span class="group-label" aria-hidden="true">Development builds</span><ul role="group" aria-label="Development builds"><li><a href="../../dev/guide/quic.html"><span>dev</span><span class="devof">main at <code>'"${SHA:0:7}"'</code></span></a></li></ul></li><li class="group"><span class="group-label" aria-hidden="true">Releases</span><ul role="group" aria-label="Releases"><li><a href="../../0.4.0/guide/quic.html"><span>0.4.0</span>'*'</details> <a class="newer" href="../../0.4.0/guide/quic.html">Latest release: 0.4.0</a>')
  pass "switcher: groups (this page, dev of its commit, releases; no rc older than the release), a link to the latest release's page" ;;
  *) fail "switcher groups" "$sw" ;; esac
grep -q '<summary><span class="sr">Version </span>dev <span class="devof">main at <code>'"${SHA:0:7}"'</code></span></summary>' "$tmp/pre/dev/guide/quic.html" \
  && grep -q 'class="newer" href="../../0.4.0/guide/quic.html"' "$tmp/pre/dev/guide/quic.html" \
  && ! grep -q 'class="newer"' "$tmp/pre/0.4.0/guide/quic.html" \
  && pass "switcher: a dev page names its commit of main and links the latest release; the latest release links nothing" \
  || fail "switcher dev and latest"
mkdir -p "$tmp/snaponly"; build 0.6.0-SNAPSHOT main "$tmp/snaponly"; build 0.5.0-SNAPSHOT main "$tmp/snaponly"
[ "$(latest_of "$tmp/snaponly")" = 0.6.0-SNAPSHOT ] && "${site[@]}" check "$tmp/snaponly" >/dev/null 2>&1 \
  && pass "only -SNAPSHOT builds (a local build): latest/ is the newest" || fail "snapshot-only latest" "$(latest_of "$tmp/snaponly")"
# one prerelease form, X.Y.Z-alphaN/-betaN/-rcN (N from 1), in the site and in every release tool
bad=0; for v in 0.4.0-rc.1 0.4.0-rc01 0.4.0-rc0 0.4.0-RC1 0.4.0-preview1 01.4.0; do build "$v" "v$v" "$tmp/badver" && bad=1; done
mkdir -p "$tmp/pre/0.4.0-rc.11/guide"; "${site[@]}" index "$tmp/pre" 2>/dev/null
[ $bad = 0 ] && ! grep -q '0.4.0-rc.11' "$tmp/pre/index.html" \
  && pass "negative_versionForm: rc.1, rc01, rc0, RC1, preview1 and a leading zero are refused; such a directory is not listed" \
  || fail "negative_versionForm"
# every release tool and workflow takes the same form: site.py's is tools/release/version.py's, which refuses a copy
# anywhere else (tools/release/version-test.sh, version.py scan in the lint gates)
"$py" -I -c 'import importlib.util, sys; sys.dont_write_bytecode = True
s = importlib.util.spec_from_file_location("s", "tools/docs/site.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
assert m.VERSION is sys.modules["ksl_version"].VERSION' 2>/dev/null && python3 -I tools/release/version.py scan > /dev/null 2>&1 \
  && pass "every release tool and workflow takes the same version form (tools/release/version.py)" || fail "version forms differ" "$(python3 -I tools/release/version.py scan 2>&1 | head -5)"
# the landing search box only when latest/ has a search index (a directory of an older generator has none)
mkdir -p "$tmp/oldonly/0.2.1/guide" "$tmp/oldonly/0.2.1/api"
printf '<html><body>0.2.1</body></html>\n' | tee "$tmp/oldonly/0.2.1/guide/index.html" > "$tmp/oldonly/0.2.1/api/index.html"
"${site[@]}" index "$tmp/oldonly" 2>/dev/null
! grep -q 'id="ksl-search"' "$tmp/oldonly/index.html" && grep -q 'id="ksl-search"' "$out/index.html" \
  && pass "landing: no search box when latest/ has no search index, one when it has" || fail "landing search box"
if "${site[@]}" build --version 0.4.0-SNAPSHOT --ref main --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/devbad" --dir dev >/dev/null 2>&1 \
  || "${site[@]}" build --version 0.4.0-SNAPSHOT --ref main --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/devbad" --snapshot "$SHA" >/dev/null 2>&1 \
  || "${site[@]}" build --version 0.4.0-SNAPSHOT --ref main --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/devbad" --dir dev --snapshot abc123 >/dev/null 2>&1 \
  || "${site[@]}" build --version 0.4.0-SNAPSHOT --ref main --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/devbad" --dir latest >/dev/null 2>&1; then
  fail "negative_devArguments: dev without a snapshot, a snapshot without dev, a short SHA or another directory was accepted"
else pass "negative_devArguments: dev and the snapshot go together, a full SHA, no other directory"; fi

# the version to install: whatever a guide's Markdown names, a release's pages give that release, dev's the published
# version (or a newer final release of the site), pages published earlier are corrected by `index`, and check refuses a
# page that differs
py_site() { "$py" -I -B - "$@"; }
load='import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("s", "tools/docs/site.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)'
vr="$tmp/verrepo"; mkdir -p "$vr/docs/guide"; cp "$repo/docs/guide/"* "$vr/docs/guide/"
cat >> "$vr/docs/guide/tls.md" <<'EOF'

```kotlin
implementation(platform("io.kuicksilver:kuicksilver-bom:0.2.9"))
```

```swift
.package(url: "https://github.com/kuicksilver/kuicksilver-swift", .upToNextMinor(from: "0.2.9")),
```

It downloads `https://github.com/kuicksilver/kuicksilver/releases/download/v0.2.9/Kuicksilver.xcframework.zip`. Needs
`io.kuicksilver:kuicksilver-tls:0.2.8` or newer.
EOF
vb() { "${site[@]}" build --version "$1" --ref main --api "$tmp/api" --guide "$vr/docs/guide" --out "$tmp/ver" "${@:2}" 2>/dev/null; }
vb 0.0.2-rc1; vb 0.0.3-SNAPSHOT --dir dev --snapshot "$SHA"
says() { grep -q "kuicksilver-bom:$2\"" "$1" && grep -qF "$3" "$1" && grep -q "releases/download/v$2/" "$1" && grep -q 'kuicksilver-tls:0.2.8</code> or newer' "$1"; }
exact="exact: <span class=\"tok-s\">\""; range=".upToNextMinor(from: <span class=\"tok-s\">\""
case "$pubv" in *-*) req="$exact$pubv\"" ;; *) req="$range$pubv\"" ;; esac
says "$tmp/ver/0.0.2-rc1/guide/tls.html" 0.0.2-rc1 "${exact}0.0.2-rc1\"" && says "$tmp/ver/latest/guide/tls.html" 0.0.2-rc1 "${exact}0.0.2-rc1\"" \
  && says "$tmp/ver/dev/guide/tls.html" "$pubv" "$req" && "${site[@]}" check "$tmp/ver" >/dev/null 2>&1 \
  && pass "version: a release's snippets name that release (Swift: exact for a prerelease), dev's the published one; a minimum version in the text stays" \
  || fail "version in snippets" "$(grep -h 'kuicksilver-bom:\|kuicksilver-swift"' "$tmp/ver"/*/guide/tls.html)"
vb 99.0.0
says "$tmp/ver/dev/guide/tls.html" 99.0.0 "${range}99.0.0\"" && says "$tmp/ver/0.0.2-rc1/guide/tls.html" 0.0.2-rc1 "${exact}0.0.2-rc1\"" \
  && says "$tmp/ver/99.0.0/guide/tls.html" 99.0.0 "${range}99.0.0\"" && "${site[@]}" check "$tmp/ver" >/dev/null 2>&1 \
  && pass "version: a final release published later moves dev's snippets to it, without a change of the file, and no older release's" || fail "version after a final release"
grep -q 'kuicksilver-bom:0.3.0"' llms-full.txt && ! grep -q 'kuicksilver-bom:0.3.0"' "$tmp/ver/llms-full.txt" && grep -q 'kuicksilver-bom:99.0.0"' "$tmp/ver/llms-full.txt" \
  || ! grep -q 'kuicksilver-bom:0.3.0"' llms-full.txt && pass "version: the site's llms-full.txt names it too" || fail "version in llms-full.txt"
vneg() { # <name> <sed expression on 99.0.0's tls page> <expected>
  local d="$tmp/vneg-$1" msg; cp -R "$tmp/ver" "$d"; sed "$2" "$tmp/ver/99.0.0/guide/tls.html" > "$d/99.0.0/guide/tls.html"
  msg="$("${site[@]}" check "$d" 2>/dev/null)" && { fail "negative_version_$1: check passed"; return; }
  case "$msg" in *"99.0.0/guide/tls.html: $3"*) pass "negative_version_$1 fails the check" ;; *) fail "negative_version_$1" "$msg" ;; esac
}
vneg otherBom 's/kuicksilver-bom:99.0.0/kuicksilver-bom:99.0.1/' "installs io.kuicksilver:kuicksilver-bom:99.0.1, not 99.0.0"
vneg misspelt 's/kuicksilver-bom:99.0.0/kuicksilver-bom:99.0.0.RC/' "installs io.kuicksilver:kuicksilver-bom:99.0.0.RC, not 99.0.0"
vneg swift 's/from: <span class="tok-s">"99.0.0"/from: <span class="tok-s">"98.0.0"/' "installs the Swift package 98.0.0"
vneg download 's/download\/v99.0.0/download\/v98.0.0/' "names the download of 98.0.0"
vneg unpublished 's/Back to/99.0.0, will be on <b>Maven<\/b> Central. Back to/' "says that 99.0.0 is not published"
# every way our own files have said it, in a Markdown file too: the release's name marked up, a line break inside
printf '%s\n' "$load" '
said = lambda text, name="0.3.0", block=m.MD_FENCE: m.version_problems(text, name, name, block) != []
for bad in ("0.3.0 is in preparation: until it is on Maven Central, use `0.3.0-rc1`.", "describe **0.3.0**, the\nrelease in preparation:", "`0.3.0` is still in preparation",
            "**Until 0.3.0 is on Maven\nCentral**, build it", "> 0.3.0, the release\n> in preparation.", "0.3.0 is not yet on Maven Central", "0.3.0, will be on Maven Central"):
    assert said(bad), bad
for good in ("0.4.0 is in preparation", "0.3.0 is on Maven Central", "0.3.0-rc1 is in preparation", "10.3.0 is in preparation", "`0.3.0-rc1` until 0.3.0.1 is out", "0.3.0. In preparation: 0.4.0"):
    assert not said(good), good
assert not said("0.3.0 is in preparation", "dev") and not said("0.3.0 is in preparation", "0.3.0-rc1") and said("<p><b>0.3.0</b> is in\npreparation</p>", block=None)' | py_site \
  && pass "version: every wording that calls the pages' own release unpublished is found, in HTML and in Markdown; another version's is not" || fail "version_problems wordings"
# a page an older generator published, with the wrong version: `index` alone repairs it
cp -R "$tmp/ver" "$tmp/verold"; sed -i.bak 's/bom:99.0.0/bom:98.0.0/' "$tmp/verold/99.0.0/guide/tls.html"; rm "$tmp/verold/99.0.0/guide/tls.html.bak"
"${site[@]}" index "$tmp/verold" 2>/dev/null; diff -r "$tmp/ver" "$tmp/verold" > /dev/null \
  && pass "version: index repairs a page published with another version (in its directory and in latest/), and nothing else" || fail "version repair by index"
printf '%s\n' "$load" '
tmp = sys.argv[1]; m.PUBLISHED_FILE = os.path.join(tmp, "pub")
def put(text): open(m.PUBLISHED_FILE, "w").write(text)
put("# note\n0.3.0-rc2\n")
final = lambda *v: [{"dir": x, "kind": m.kind_of(x)} for x in v]
assert m.install_version("dev") == "0.3.0-rc2" and m.install_version("0.4.0-SNAPSHOT") == "0.3.0-rc2" and m.install_version("0.2.1") == "0.2.1"
assert m.install_version("dev", final("0.3.0", "0.3.0-rc3", "0.2.1")) == "0.3.0" and m.install_version("dev", final("0.2.1")) == "0.3.0-rc2"
snap = "<pre>\"io.kuicksilver:kuicksilver-bom:0.4.0-SNAPSHOT\"</pre>"
assert m.write_versions(snap, "0.3.0") == snap and m.version_problems(snap, "dev", "0.3.0") and not m.version_problems(snap + "mavenLocal()", "dev", "0.3.0")
for bad in ("", "0.4.0-SNAPSHOT\n", "0.3.0\n0.4.0\n", "v0.3.0\n"):
    put(bad)
    try: m.published(); raise AssertionError(bad)
    except SystemExit: pass
m.CORRECTIONS_FILE = os.path.join(tmp, "corr"); open(m.CORRECTIONS_FILE, "w").write("[{\"version\": \"0.3.0\"}]")
try: m.corrections(); raise AssertionError("corrections")
except SystemExit: pass' | py_site "$tmp" \
  && pass "version: the file's version or a newer final release; a -SNAPSHOT only beside mavenLocal(); negative_publishedFile and negative_correctionsFile are refused" || fail "install_version rules"
# corrections.json: a frozen page's text that became untrue is replaced by index, once; check refuses a page that has it
printf '%s\n' "$load" '
import json, shutil
tmp, src = sys.argv[1:]; site = os.path.join(tmp, "corrsite"); shutil.copytree(src, site)
m.CORRECTIONS_FILE = os.path.join(tmp, "corr.json")
json.dump([{"version": "99.0.0", "page": "guide/tls.html", "find": "Back to", "replace": "Return to", "why": "test"},
           {"version": "1.2.3", "page": "guide/tls.html", "find": "a", "replace": "b", "why": "no such version"}], open(m.CORRECTIONS_FILE, "w"))
sys.stdout = open(os.devnull, "w")
assert m.check(site) == 1; m.landing(site); assert m.check(site) == 0
read = lambda d: open(os.path.join(site, d, "guide/tls.html")).read()
assert "Return to" in read("99.0.0") and "Return to" in read("latest") and "Back to" in read("dev")
before = read("99.0.0"); m.landing(site); assert read("99.0.0") == before' | py_site "$tmp" "$tmp/ver" 2>/dev/null \
  && pass "corrections: applied to that version's page and its latest/ copy, once; negative_correctionNotApplied fails the check" || fail "corrections"
# a page as a pattern: every page it matches is corrected and checked, HTML and Markdown and the llms files; a correction
# whose text no page has is named, one of a page the version lacks is not
printf '%s\n' "$load" '
import contextlib, io, json, shutil
tmp, src = sys.argv[1:]; site = os.path.join(tmp, "corrsite2"); shutil.copytree(src, site)
m.CORRECTIONS_FILE = os.path.join(tmp, "corr2.json"); at = lambda *p: os.path.join(site, "99.0.0", *p); read = lambda *p: open(at(*p), encoding="utf-8").read()
open(at("llms-full.txt"), "w").write("an old claim\n"); open(at("guide", "other.md"), "w").write("Back to it\n")
fix = lambda page, find, new: {"version": "99.0.0", "page": page, "find": find, "replace": new, "why": "test"}
def index(*fixes):
    json.dump(fixes, open(m.CORRECTIONS_FILE, "w")); err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err): m.landing(site); return err.getvalue()
good = [fix("guide/*.md", "Back to", "Return to"), fix("llms-full.txt", "old claim", "true one"), fix("guide/t*.html", "Back to", "Return to"), fix("guide/gone.html", "x", "y")]
json.dump(good, open(m.CORRECTIONS_FILE, "w")); found = io.StringIO()
with contextlib.redirect_stdout(found), contextlib.redirect_stderr(io.StringIO()): assert m.check(site) == 1
for page in ("guide/tls.md", "guide/other.md", "guide/tls.html", "llms-full.txt"): assert f"99.0.0/{page}: a correction of corrections.json is not applied" in found.getvalue(), found.getvalue()
assert index(*good) == "", "first run"; assert index(*good) == "", "second run"
assert "Return to" in read("guide", "tls.md") and "Return to" in read("guide", "other.md") and "true one" in read("llms-full.txt") and "Return to" in read("guide", "tls.html")
assert index(fix("guide/tls.html", "no such text", "its new text"), fix("guide/*.md", "nor this", "its new text"), fix("llms-full.txt", "nor that", "its new text")).splitlines() == [
    f"site.py: 99.0.0/{p}: a correction of corrections.json finds nothing" for p in ("guide/tls.html", "guide/*.md", "llms-full.txt")]' | py_site "$tmp" "$tmp/ver" \
  && pass "corrections: a pattern of pages, Markdown copies and llms files; negative_correctionFindsNothing is named" || fail "corrections of Markdown, by pattern"
# the published 0.3.0-rc1 page's highlights are CHANGELOG.md's, in HTML and Markdown alike, as long as CHANGELOG.md has
# the section: the release commit of 0.3.0 merges it into its own (docs/release.md)
printf '%s\n' "$load" '
import html, re
log = open("CHANGELOG.md", encoding="utf-8").read()
if not re.search(r"^## \[0\.3\.0-rc1\]", log, re.M): sys.exit(0)
block = re.search(r"^## \[0\.3\.0-rc1\].*?^### Highlights\n(.*?)^### ", log, re.S | re.M).group(1)
assert 5 <= len(re.findall("^- ", block, re.M)) <= 10 and all("](docs/" in e for e in re.split("^- ", block, flags=re.M)[1:]), "each of 5 to 10 highlights links its guide"
words = lambda s: re.sub(r"\W+", " ", re.sub(r"\]\([^)]*\)", "", s)).strip()
shown = {c["page"][-4:]: c["replace"] for c in m.corrections() if c["page"].startswith("guide/changelog-0-3-0-rc1.") and "Highlights of CHANGELOG" in c["why"]}
page = re.search(r"</h3>\n(.*)<h3 ", shown["html"], re.S).group(1); copy = re.search(r"### Highlights\n(.*)### ", shown["1.md"], re.S).group(1)
assert words(html.unescape(re.sub("<[^>]+>", "", page))) == words(block) and words(copy) == words(block)' | py_site \
  && pass "changelog: the published page's highlights say what CHANGELOG.md's do, five to ten, each with a link" || fail "highlights differ from CHANGELOG.md"
# a release's date is its tag's, in UTC, not its commit's; pages.yml, which builds from a checkout without the tag, hands it on
gr="$tmp/daterepo"; git init -q "$gr"
gd() { TZ=UTC GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org GIT_COMMITTER_DATE="$1" GIT_AUTHOR_DATE="$1" git -C "$gr" "${@:2}"; }
gd 2027-01-01T23:00:00Z commit -q --allow-empty -m x; gd 2027-01-03T01:30:00+05:00 tag -a -m x v9.0.0; gd 2027-01-05T00:00:00Z tag v9.0.1
rd="$PWD/tools/docs/release-date.sh"
[ "$(cd "$gr" && bash "$rd" 9.0.0)" = 2027-01-02T20:30:00Z ] && [ "$(cd "$gr" && bash "$rd" 9.0.1)" = 2027-01-01T23:00:00Z ] \
  && ! (cd "$gr" && bash "$rd" 9.0.2) >/dev/null 2>&1 \
  && grep -qF 'date=$(bash tools/docs/release-date.sh "$1")' .github/workflows/pages.yml && grep -qF 'DOCS_DATE: ${{ needs.resolve.outputs.date }}' .github/workflows/pages.yml \
  && grep -qF '"${DOCS_DATE:-$(bash tools/docs/release-date.sh "$version"' tools/docs/site.sh \
  && pass "release date: the tag's own, in UTC; a lightweight tag's commit; negative_noTag; pages.yml passes it to the build" || fail "release date"
# the repository's own words: the prerelease its documents call published is the one the site tells to install; while that
# one is a prerelease of the version in preparation they name it, and with a final release published they need not
line="$(python3 -I tools/release/version.py default)"; line="${line%-SNAPSHOT}"
bad=""; for f in README.md docs/install.md docs/guide/quickstart.md llms-small.txt; do
  named="$(tr '\n' ' ' < "$f" | sed 's/> //g' | grep -oE '\*\*[0-9]+\.[0-9]+\.[0-9]+-(alpha|beta|rc)[0-9]+\*\*,([a-z ]*,)? is on Maven +Central' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+-[a-z]+[0-9]+' | sort -u)"
  want=; if tr '\n' ' ' < "$f" | sed 's/> //g' | grep -q 'in preparation'; then case "$pubv" in "$line"-*) want="$pubv" ;; esac; fi
  if [ "$named" != "$want" ] && [ "$named" != "$pubv" ]; then bad="$bad $f:${named:-none}"; fi
done
[ -z "$bad" ] && pass "version: README, install page and quickstart call $pubv published, as tools/docs/published-version does" || fail "published version in the documents" "$bad, the file has $pubv"

# the phone layout, the landing pages, the API reference and 404.html
g="$tmp/ver/99.0.0/guide"; mkdir -p "$tmp/cards/docs/guide"; cp "$repo/docs/guide/"* "$tmp/cards/docs/guide/"
printf '\n| Option | Default | 🔒 | What `x` does? |\n|---|---|---|---|\n| `a` | 1 | 🔒 | text |\n| `b` | | | "q" |\n' >> "$tmp/cards/docs/guide/tls.md"
"${site[@]}" build --version 0.3.0 --ref main --api "$tmp/api" --guide "$tmp/cards/docs/guide" --out "$tmp/cardsout" 2>/dev/null; g="$tmp/cardsout/0.3.0/guide"
grep -q '<table class="cards">' "$g/tls.html" && grep -q '<td data-label="Default:">1</td>' "$g/tls.html" && grep -q '<td><span class="lock"><svg [^>]*aria-hidden="true">.*<span class="sr">security-sensitive</span></span></td>' "$g/tls.html" && ! grep -q '🔒' "$g/tls.html" \
  && grep -q '<td data-label="What x does?">text</td>' "$g/tls.html" && grep -q '<td data-label="Default:"></td>' "$g/tls.html" \
  && ! grep -q '<table class="cards">' "$g/quic.html" && grep -q '@container (max-width: 720px)' "$g/tls.html" && grep -q 'table.cards td:empty { display: none; }' "$g/tls.html" \
  && pass "a guide table of three columns or more names each cell's column, for the row cards of a narrow page; one of two stays a table" || fail "table cards" "$(grep '<t[dr]' "$g/tls.html")"
for l in ru zh; do
  grep -q '<a href="../dev/index.html"' "$out/$l/index.html" && grep -q '<a href="../0.4.0-rc1/index.html"' "$out/$l/index.html" \
    && grep -q 'data-index="../latest/search-index.js" data-root="../latest/"' "$out/$l/index.html" && pass "landing $l: version menu and search" || fail "landing $l: version menu and search"
done
grep -q '0.4.0-rc1 (prerelease)\|\["0.4.0-rc1", "prerelease"\]' "$out/versions.js" && grep -q '\["dev", ""\]' "$out/versions.js" && ! grep -q "${SHA:0:7}" "$out/versions.js" && grep -q 'var verified = \[' "$out/versions.js" \
  && pass "API version menu: one file for every page, without the snapshot's commit (it changes with releases only)" || fail "versions.js" "$(head -5 "$out/versions.js")"
# an API reference an older generator published: index gives it the way back, once, and leaves Dokka's fragments alone
cp -R "$out" "$tmp/oldapi"; a="$tmp/oldapi/0.3.0/api"; rm -r "$a"; cp -R "$tmp/api" "$a"
printf '<html><head><style class="ksl-api">old {}</style></head><body><nav class="ksl-site top" style="x"><a href="old">Guide</a></nav><p>Guide: <code class="lang-kotlin">docs/guide/tls.md</code>, <code class="lang-kotlin">docs/guide/gone.md</code></p></body></html>\n' > "$a/mod/guide.html"
printf '<div class="toc--part">menu</div>\n' > "$a/navigation.html"; cp "$a/navigation.html" "$tmp/navigation.html"
"${site[@]}" index "$tmp/oldapi" 2>/dev/null
grep -q 'data-page="api/mod/guide.html"' "$a/mod/guide.html" && ! grep -q 'href="old"\|old {}' "$a/mod/guide.html" && cmp -s "$a/navigation.html" "$tmp/navigation.html" \
  && grep -q '<a href="../../guide/tls.html"><code class="lang-kotlin">docs/guide/tls.md</code></a>, <code class="lang-kotlin">docs/guide/gone.md</code>' "$a/mod/guide.html" \
  && grep -q 'versions.js"' "$tmp/oldapi/latest/api/mod/-codec/index.html" && cp -R "$tmp/oldapi" "$tmp/oldapi2" && "${site[@]}" index "$tmp/oldapi2" 2>/dev/null \
  && diff -r "$tmp/oldapi" "$tmp/oldapi2" > /dev/null && pass "API reference published earlier: the site's header and guide links added by index, once" || fail "old API reference" "$(cat "$a/mod/guide.html")"
grep -q '<style class="ksl-api">' "$out/dev/api/mod/index.html" && grep -q '<div class="snapshot" role="note"><strong>' "$out/dev/api/mod/index.html" && grep -q '.theme-dark .snapshot {' "$out/dev/api/mod/index.html" \
  && pass "dev API: the snapshot banner follows Dokka's dark theme" || fail "dev API banner"
nf="$out/404.html"
grep -q '<h1>Page not found</h1>' "$nf" && grep -q 'href="/kuicksilver/latest/guide/index.html"' "$nf" && ! grep -oE '(href|src|data-index|data-root)="[^"]*"' "$nf" | grep -vE '="(/kuicksilver/|https://github.com/|#content)' | grep -q . \
  && pass "404.html: every address from the site's path (it is shown at any depth)" || fail "404.html" "$(grep -oE '(href|src|data-[a-z]+)="[^"]*"' "$nf" | head -20)"
cp -R "$out" "$tmp/neg404"; printf '<html><body><a href="/kuicksilver/gone/index.html">x</a></body></html>\n' > "$tmp/neg404/404.html"
if "${site[@]}" check "$tmp/neg404" >/dev/null 2>&1; then fail "negative_404Link: check passed"; else pass "negative_404Link: a broken link from the site's path fails the check"; fi
# a page the other version lacks: the page it is a part of, else its section's index, and the menu says so
sp="$tmp/miss"; mkdir -p "$sp/docs/guide"; cp "$repo/docs/guide/"* "$sp/docs/guide/"
printf '%s\n' '[[split]]' 'page = "quic"' 'parts = [{ name = "quic-more", title = "More", from = "content-1" }]' >> "$sp/docs/guide/nav.toml"
build 0.3.0 v0.3.0 "$tmp/missout"; "${site[@]}" build --version 0.4.0 --ref main --api "$tmp/api" --guide "$sp/docs/guide" --out "$tmp/missout" 2>/dev/null
for d in 0.3.0 0.4.0; do mkdir -p "$tmp/missout/$d/verify"; printf '<html lang="en"><body><!--ksl:versions--><!--/ksl:versions--></body></html>\n' > "$tmp/missout/$d/verify/index.html"; done
cp "$tmp/missout/0.4.0/verify/index.html" "$tmp/missout/0.4.0/verify/new.html"; "${site[@]}" index "$tmp/missout" 2>/dev/null
grep -q '<a href="../../0.3.0/guide/quic.html"><span>0.3.0</span><span class="badge final">final</span> <span class="missing">without this page</span></a>' "$tmp/missout/0.4.0/guide/quic-more.html" \
  && grep -q '<a href="../../0.3.0/verify/index.html"><span>0.3.0</span>.*without this page' "$tmp/missout/0.4.0/verify/new.html" && ! grep -q '<span class="missing">' "$tmp/missout/0.4.0/guide/quic.html" \
  && "${site[@]}" check "$tmp/missout" >/dev/null 2>&1 && pass "switcher: a page another version lacks leads to the page it is a part of, else its section, and says so" || fail "switcher to a version without the page"
# a tag without nav.toml built with this one: a page written since is left out, only when it is said to be borrowed
bn="$tmp/borrowed"; mkdir -p "$bn/docs/guide"; cp "$repo/docs/guide/"* "$bn/docs/guide/"; sed -i.bak 's/"notes"/"notes", "newer"/' "$bn/docs/guide/nav.toml"; rm "$bn/docs/guide/nav.toml.bak"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$bn/docs/guide" --out "$tmp/bnout" --borrowed-nav 2>/dev/null && ! grep -q 'newer.html' "$tmp/bnout/0.3.0/guide/index.html" \
  && ! "${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$bn/docs/guide" --out "$tmp/bnout2" 2>/dev/null \
  && grep -q 'DOCS_BORROWED_NAV=1 >> "$GITHUB_ENV"' .github/workflows/pages.yml && grep -q 'site-tools/tools/docs/published-version site-tools/tools/docs/corrections.json' .github/workflows/pages.yml \
  && grep -q 'cp -R site-tools/docs/site docs/site' .github/workflows/pages.yml \
  && pass "an older tag builds with a later nav.toml: its missing pages left out; a guide's own nav.toml stays strict" || fail "borrowed nav.toml"
printf '%s\n' "$load" '
import re
S, J = m.STYLE, m.SCRIPT
def lum(h): v = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]; v = [x / 12.92 if x <= .04045 else ((x + .055) / 1.055) ** 2.4 for x in v]; return .2126 * v[0] + .7152 * v[1] + .0722 * v[2]
def ratio(a, b): a, b = sorted((lum(a), lum(b)), reverse=True); return (a + .05) / (b + .05)
light, dark = [dict(re.findall(r"--([a-z]+): (#[0-9a-f]{6})", b)) for b in re.findall(r":root \{(.*?)\}", S, re.S)[:2]]
for t in (light, dark):
    for k in "kscnapvt": assert ratio(t[k], t["code"]) >= 4.5, (k, t[k], ratio(t[k], t["code"]))
    for a, b in (("fg", "bg"), ("muted", "bg"), ("link", "bg"), ("fg", "hi"), ("fg", "code"), ("link", "hi")): assert ratio(t[a], t[b]) >= 4.5, (a, b, ratio(t[a], t[b]))
bg = re.search(r"\.snapshot \{ background: (#3b2e00)", S).group(1); link = re.search(r"\.snapshot a \{ color: (#[0-9a-f]{6}); \} \}", S).group(1)
assert ratio(link, bg) >= 4.5 and ratio(link, dark["code"]) >= 4.5
assert ".clip main pre:not(:has(> .language-text)) { padding-top: 38px; }" in S and "clip" in m.HEAD_SCRIPT and ".js .search[hidden] { display: block !important; visibility: hidden; }" in S
assert ".js:not(.ready) nav.pages details > :not(summary) { display: none; }" in S and "classList.add(\"ready\")" in J and "nav.scrollTop +=" in J
fail = J[J.index("s.onerror"):]; fail = fail[:fail.index("};")]; assert "searchfailed" in fail and "index = []" not in fail
about = J[J.index("var about ="):]; assert "about.indexOf(w) >= 0" in about[:about.index("var sections")], "a search reads what nav.toml says of a page"' | py_site \
  && pass "style: contrast of text, links, code and of the snapshot banner is 4.5 or more; the copy buttons, the search and the phone's page list keep their place from the first paint; a search that did not load says so" || fail "style and script rules"

# negative controls
neg="$tmp/neg"; cp -R "$out" "$neg"
printf '<html><body><a href="nowhere.html">x</a></body></html>\n' > "$neg/0.3.0/guide/extra.html"
if "${site[@]}" check "$neg" >/dev/null 2>&1; then fail "negative_brokenGuideLink: check passed"; else pass "negative_brokenGuideLink fails the check"; fi
cp -R "$out" "$tmp/neg2"
printf '<html><body><a href="quic.html#no-such-heading">x</a></body></html>\n' > "$tmp/neg2/0.3.0/guide/extra.html"
if "${site[@]}" check "$tmp/neg2" >/dev/null 2>&1; then fail "negative_missingAnchor: check passed"; else pass "negative_missingAnchor fails the check"; fi
# nav.toml is the one list of the guide's pages: a page missing from it, a name that is no page, a page twice, no file,
# a page named index (it would replace the guide's index) all fail the build, naming the problem
navneg() { # <name> <expected message> <nav.toml content or - for none> [extra page]
  local r="$tmp/nav-$1"; mkdir -p "$r/docs/guide"; cp "$repo/docs/guide/"*.md "$r/docs/guide/"
  [ "$3" = - ] || printf '%s\n' "$3" > "$r/docs/guide/nav.toml"
  [ -z "${4:-}" ] || printf '# Extra\n' > "$r/docs/guide/$4.md"
  local msg; msg="$("${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$r/docs/guide" --out "$tmp/nav-out-$1" 2>&1)" \
    && { fail "negative_nav_$1: the build passed"; return; }
  case "$msg" in *"$2"*) pass "negative_nav_$1 fails the build: $2" ;; *) fail "negative_nav_$1" "$msg" ;; esac
}
both='[[group]]
title = "All"
pages = ["quic", "tls", "notes"]'
# a generated guide page: "platforms" from the Platforms section of docs/stability.md, when nav.toml lists it
gp="$tmp/genpage"; mkdir -p "$gp/docs/guide"; cp "$repo/docs/guide/"*.md "$gp/docs/guide/"
printf '%s\n' '[[group]]' 'title = "All"' 'pages = ["quic", "tls", "notes", "platforms"]' > "$gp/docs/guide/nav.toml"
printf '# Stability\n\n## Platforms\n\nTargets: `jvm`, see [the iOS checklist](guide/ios.md#x) and [limits](#limits-per-platform).\n\n### Limits per platform\n\nNone.\n\n## Kotlin version\n\n2.4.\n' > "$gp/docs/stability.md"
printf '\nSee [platforms](../stability.md#platforms), [limits](../stability.md#limits-per-platform) and [Kotlin](../stability.md#kotlin-version).\n' >> "$gp/docs/guide/tls.md"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$gp/docs/guide" --out "$tmp/genout" 2>/dev/null
g="$tmp/genout/0.3.0/guide"
grep -q '<h1 id="platforms">Platforms</h1>' "$g/platforms.html" && grep -q '<h2 id="limits-per-platform">Limits per platform' "$g/platforms.html" \
  && ! grep -q 'Kotlin version' "$g/platforms.html" && grep -q 'blob/v0.3.0/docs/guide/ios.md#x\|href="ios.md' "$g/platforms.html" \
  && grep -q 'href="platforms.html">platforms</a>' "$g/tls.html" && grep -q 'href="platforms.html#limits-per-platform">limits</a>' "$g/tls.html" \
  && grep -q 'blob/v0.3.0/docs/stability.md#kotlin-version' "$g/tls.html" && grep -q '<a href="platforms.html"' "$g/index.html" \
  && pass "generated page: platforms from docs/stability.md (its section only), links into that section go to it, others to GitHub" \
  || fail "generated platforms page"
rm "$gp/docs/stability.md"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$gp/docs/guide" --out "$tmp/genout2" 2>/dev/null \
  && [ ! -e "$tmp/genout2/0.3.0/guide/platforms.html" ] && ! grep -q 'platforms.html' "$tmp/genout2/0.3.0/guide/index.html" \
  && pass "generated page: a tree without its source (an older tag with this nav.toml) builds without it" || fail "generated page without source"
# whole documents and pieces of them as pages: a section with a page of its own is a link in the whole one, the changelog
# is a page per release, links between the documents stay on the site, old index anchors stay, the search finds them
gh=https://github.com/kuicksilver/kuicksilver/blob/main/; sm="$tmp/sitemap"; mkdir -p "$sm/docs/guide" "$sm/samples"; cp "$repo/docs/guide/"*.md "$sm/docs/guide/"
printf '%s\n' '[[group]]' 'title = "All"' 'was = ["before"]' 'pages = ["quic", "tls", "notes", "install", "modules", "samples", "stability", "changelog"]' \
  '[about]' 'install = "How to add it."' > "$sm/docs/guide/nav.toml"
printf '<!-- licence -->\n# Install\n\n## Gradle\n\nSee [modules](#modules), [status](stability.md) and [news](../CHANGELOG.md#fixed).\n\n```md\n## Modules\n[x](../CHANGELOG.md) <!-- kept -->\n```\n\n## Modules\n\nOne artifact, `[a](b.md)`.\n\n## Next\n\nDone.\n' > "$sm/docs/install.md"
printf '# Status and stability\n\n[install](install.md#gradle) [try](../README.md#see-it-work) [samples](../samples/README.md)\n' > "$sm/docs/stability.md"
printf '# Readme\n\n## See it work\n\n[demo](samples/demo/README.md)\n\n## Other\n' > "$sm/README.md"
printf '# Samples\n\nIntro.\n\n## Where the library comes from\n\nHere.\n\n## For maintainers\n\nNot shown.\n' > "$sm/samples/README.md"
printf '# Changelog\n\n## [Unreleased]\n\n## [0.3.0] - 2027-01-02\n\n### Fixed\n\n- `one` of "io.kuicksilver:kuicksilver-bom:0.1.0"\n\n## [0.2.0] - 2026-10-18\n\n- two\n' > "$sm/CHANGELOG.md"
printf '# K\n\n> About.\n\n- [Small](%sllms-small.txt): first\n- [Q](%sdocs/guide/quic.md)\n- [I](%sdocs/install.md#gradle)\n- [S](%sSECURITY.md)\n' "$gh" "$gh" "$gh" "$gh" > "$sm/llms.txt"
printf '# K\n\n> About.\n\n```kotlin\n"io.kuicksilver:kuicksilver-bom:0.1.0"\n```\n' > "$sm/llms-small.txt"
smmsg="$("${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$sm/docs/guide" --out "$tmp/smout" 2>&1; "${site[@]}" index "$tmp/smout" 2>&1; "${site[@]}" check "$tmp/smout" 2>&1 || echo "check failed")"
smmsg="$smmsg$(python3 -I - "$tmp/smout/0.3.0" 2>&1 <<'PY' || echo "check failed"
import os, sys
d = sys.argv[1]; r = lambda n: open(os.path.join(d, "guide", n + ".html"), encoding="utf-8").read()
def has(page, *want):
    for w in want: assert w in r(page), (page, w)
has("install", '<h1 id="install">', '<a href="modules.html">modules</a>', '<a href="stability.html">status</a>', '<h2 id="modules">',
    'This has a page of its own: <a href="modules.html">Modules</a>', '<h2 id="next">', '[x](../CHANGELOG.md) &lt;!-- kept --&gt;')
assert "One artifact" not in r("install") and "licence" not in r("install")
has("modules", '<h1 id="which-module">Which module</h1>', "One artifact, <code>[a](b.md)</code>")
has("samples", '<h1 id="samples">Samples</h1>', 'blob/v0.3.0/samples/demo/README.md', '<h2 id="where-the-library-comes-from">')
assert "Not shown" not in r("samples")
has("stability", 'href="install.html#gradle"', '<a href="samples.html">try</a>', '<a href="samples.html">samples</a>')
has("changelog", '<a href="changelog-0-3-0.html">0.3.0 (2027-01-02)</a>', '<a href="changelog-0-2-0.html">', 'aria-current="true">Changelog</a>')
assert not os.path.exists(os.path.join(d, "guide", "changelog-unreleased.html"))
has("changelog-0-3-0", '>0.3.0 (2027-01-02)</h1>', 'aria-current="true">Changelog</a>', "kuicksilver-bom:0.1.0")
has("index", '<span id="before"></span>', '<dt><a href="install.html">Install</a></dt><dd>How to add it.</dd>')
assert '"a":"How to add it."' in open(os.path.join(d, "search-index.js"), encoding="utf-8").read()
assert "changelog-0-3-0.html" not in r("tls") and ">Changelog</a>" in r("tls")
s = open(os.path.join(d, "search-index.js"), encoding="utf-8").read()
for w in ('"Install"', '"Which module"', '"Samples"', '"Status and stability"', '"Changelog"'): assert w in s, w
PY
)"
case "$smmsg" in *"check failed"*|*Error*) fail "site map" "$smmsg" ;; *) pass "site map: install, modules, samples, status and changelog are pages made from their documents, linked to each other, in the header and in the search" ;; esac
# a split page: an overview and parts on the site, one Markdown file; every old anchor still lands
sp="$tmp/split"; mkdir -p "$sp/docs/guide"; cp "$repo/docs/guide/"*.md "$sp/docs/guide/"
printf '%s\n' '[[group]]' 'title = "All"' 'pages = ["quic", "tls", "notes"]' '[[split]]' 'page = "quic"' \
  'parts = [{ name = "quic-more", title = "More QUIC", from = "markup-in-a-heading--more" }, { name = "quic-gone", title = "Gone", from = "nope" }]' \
  > "$sp/docs/guide/nav.toml"
printf '\nSee [the third level](quic.md#a-third-level).\n' >> "$sp/docs/guide/tls.md"
printf '\nBack to [limits](#limits-and-pipes), on to [the third](#a-third-level).\n' >> "$sp/docs/guide/quic.md"
spmsg="$("${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$sp/docs/guide" --out "$tmp/splitout" 2>&1)"
g="$tmp/splitout/0.3.0/guide"
if [ -f "$g/quic-more.html" ] && [ ! -e "$g/quic-gone.html" ] && grep -q "has no section #nope: part quic-gone left out" <<<"$spmsg" \
  && grep -q '<h1>More QUIC</h1>' "$g/quic-more.html" && grep -q '<div class="part-of">Part of <a href="quic.html">' "$g/quic-more.html" \
  && grep -q 'id="a-third-level"' "$g/quic-more.html" && ! grep -q 'id="limits-and-pipes"' "$g/quic-more.html" \
  && grep -q '<li id="markup-in-a-heading--more"><a href="quic-more.html#markup-in-a-heading--more">' "$g/quic.html" \
  && grep -q '<nav class="parts-short" aria-label="The parts of this page"><p><strong>In parts:</strong> <a href="quic-more.html">More QUIC</a> · <a href="#parts-of-this-page">all sections</a>' "$g/quic.html" \
  && python3 -I -c 'import sys; t = open(sys.argv[1]).read(); assert t.index("parts-short") < t.index("<h2"), "the short list comes after the first h2"' "$g/quic.html" \
  && grep -q '<span id="a-third-level"></span>' "$g/quic.html" && grep -q 'data-anchors="{&quot;a-third-level&quot;:&quot;quic-more.html&quot;' "$g/quic.html" \
  && grep -q 'href="quic-more.html#a-third-level">the third level' "$g/tls.html" \
  && grep -q 'href="quic.html#limits-and-pipes">limits' "$g/quic-more.html" && grep -q 'href="#a-third-level">the third' "$g/quic-more.html" \
  && grep -q '<ul class="sub"><li><a href="quic-more.html"' "$g/tls.html" && grep -q 'rel="next" href="quic-more.html"' "$g/quic.html" && grep -qF 'querySelector("ul.parts[data-anchors]")' "$g/quic.html" \
  && grep -qF 'Object.prototype.hasOwnProperty.call(map, hash)' "$g/quic.html" && ! grep -qF 'hash = decodeURIComponent(location.hash.slice(1));' "$g/quic.html" \
  && python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); assert m=={"quic":{"markup-in-a-heading--more":"quic-more","a-third-level":"quic-more"}}, m' "$g/anchors.json" \
  && "${site[@]}" check "$tmp/splitout" >/dev/null 2>&1; then
  pass "split page: overview keeps every moved id and maps it, parts with their sections, links across parts and pages, sidebar and pager, an unknown anchor skipped with a warning"
else fail "split page" "$spmsg"; fi
# for programs that read Markdown: each guide page also as <page>.md beside it, announced in its head, and the llms files
# per version; the links of both lead to the pages of that version, and `check` follows them
"$py" -I -B - "$repo" context7.json "$sm" "$tmp/smout" "$tmp/splitout" <<'PY' && pass "Markdown copies and llms files: per version, links resolved, the version to install, the short file first; Context7 reads every source" || fail "Markdown copies and llms files"
import json, os, re, sys
repo, c7, src, out, split = sys.argv[1:]
r = lambda *p: open(os.path.join(*p), encoding="utf-8").read()
g = os.path.join(out, "0.3.0", "guide")
for f in os.listdir(g):
    if f.endswith(".html"):
        assert os.path.isfile(os.path.join(g, f[:-5] + ".md")), f
        assert f'<link rel="alternate" type="text/markdown" href="{f[:-5]}.md">' in r(g, f), f
quic = r(g, "quic.md")
assert quic.startswith("# QUIC with") and "[TLS](tls.md#trust-on-first-use)" in quic, quic[:400]
assert "guide:quic:sample-marker" not in quic and "val shownToo = 1" in quic and "Copyright 2026" not in quic
install = r(g, "install.md")
assert "[modules](modules.md)" in install and "[status](stability.md)" in install and "[x](../CHANGELOG.md) <!-- kept -->" in install
assert "[0.3.0 (2027-01-02)](changelog-0-3-0.md)" in r(g, "changelog.md") and "kuicksilver-bom:0.1.0" in r(g, "changelog-0-3-0.md")
assert "- [Install](install.md): How to add it." in r(g, "index.md") and "kuicksilver-bom:0.3.0" in r(g, "index.md")
part = r(split, "0.3.0", "guide", "quic-more.md")
assert part.startswith("# More QUIC\n\nPart of [") and "](quic.md)" in part and "quic.md#limits-and-pipes" in part, part[:300]
assert "- [More QUIC](quic-more.md): " in r(split, "0.3.0", "guide", "quic.md")
assert "quic-more.md#a-third-level" in r(split, "0.3.0", "guide", "tls.md")
site = "https://kuicksilver.github.io/kuicksilver/"
own, root = r(out, "0.3.0", "llms.txt"), r(out, "llms.txt")
assert "describes Kuicksilver 0.3.0." in own and f"({site}0.3.0/guide/install.md#gradle)" in own and f"({site}0.3.0/guide/quic.md)" in own, own
assert "/blob/v0.3.0/SECURITY.md)" in own and f"({site}0.3.0/llms-small.txt)" in own and "blob/main" not in own
assert "describes Kuicksilver 0.3.0." in root and f"({site}latest/guide/quic.md)" in root and f"{site}0.3.0/" not in root
assert re.search(r"\]\(([^)]*)\)", root).group(1).endswith("llms-small.txt")
assert "kuicksilver-bom:0.3.0" in r(out, "llms-small.txt")
# Context7 reads the repository, not the site: the folders it is told to read hold every source of a guide page (the
# files at the repository's root are read whatever the list says)
c = json.loads(r(repo, c7)) if os.path.isabs(c7) else json.loads(r(os.getcwd(), c7))
sources = ["docs/guide/quickstart.md", "docs/install.md", "docs/stability.md", "samples/README.md"]
site_py = r(os.getcwd(), "tools/docs/site.py")
sources += re.findall(r'\("([\w./-]+/[\w.-]+\.md)", ', site_py[site_py.index("GENERATED = {"):site_py.index("GENERATED_START")])
for s in sources:
    assert os.path.isfile(s) and any(s.startswith(f + "/") for f in c["folders"]), s
    assert not any(s.startswith(f + "/") for f in c["excludeFolders"]) and os.path.basename(s) not in c["excludeFiles"], s
PY
agentneg() { # <name> <file> <sed expression> <expected>
  local d="$tmp/aneg-$1" msg; cp -R "$tmp/smout" "$d"; sed "$3" "$tmp/smout/$2" > "$d/$2"
  if msg="$("${site[@]}" check "$d" 2>/dev/null)"; then fail "negative_$1: check passed"
  else case "$msg" in *"$2: $4"*) pass "negative_$1 fails the check" ;; *) fail "negative_$1" "$msg" ;; esac; fi
}
agentneg mdDeadLink 0.3.0/guide/quic.md 's/(tls\.md#/(gone.md#/' 'gone.md#trust-on-first-use'
agentneg mdDeadAnchor 0.3.0/guide/quic.md 's/(tls\.md#[a-z-]*/(tls.md#gone/' 'tls.md#gone (no anchor #gone)'
agentneg mdAway 0.3.0/guide/quic.md 's|(tls\.md#|(https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/docs/guide/tls.md#|' 'https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/docs/guide/tls.md#trust-on-first-use: this version has the page'
agentneg mdDeadOwnAnchor 0.3.0/guide/quic.md 's/(#limits-and-pipes)/(#gone)/' '#gone (no anchor #gone)'
agentneg mdVersion 0.3.0/guide/index.md 's/kuicksilver-bom:0.3.0/kuicksilver-bom:0.2.0/' 'installs'
agentneg llmsDeadLink llms.txt 's|latest/guide/quic\.md|latest/guide/gone.md|' 'https://kuicksilver.github.io/kuicksilver/latest/guide/gone.md'
agentneg llmsVersion llms-small.txt 's/kuicksilver-bom:0.3.0/kuicksilver-bom:0.2.0/' 'installs'
navneg badSplit "split 'quic' part 1: name (a new page name), title and from (a heading id) needed" \
  "$both"$'\n[[split]]\npage = "quic"\nparts = [{ name = "tls", title = "T", from = "content" }]'
navneg missingPage "extra.md is in no group" "$both" extra
navneg unknownPage "'gone' (group 'All') is not a page of the guide" "${both/\"notes\"]/\"notes\", \"gone\"]}"
navneg twice "'tls' is in two groups" "$both
[[group]]
title = \"Again\"
pages = [\"tls\"]"
navneg noFile "no nav.toml" -
navneg noTitle "group 1 has no title" '[[group]]
pages = ["quic", "tls", "notes"]'
navneg indexPage "index.md would replace" "$both" index
navneg badToml "nav.toml:" '[[group]] title = '
navneg notTable "group 1 is not a table" 'group = ["quic", "tls", "notes"]'
navneg sameTitle "have the same anchor #all" '[[group]]
title = "All"
pages = ["quic"]
[[group]]
title = "all"
pages = ["tls", "notes"]'
navneg fixedId "would take the page's own id #content" '[[group]]
title = "Content"
pages = ["quic", "tls", "notes"]'
grep -q '<h2 id="content-1">Content <a class="anchor" href="#content-1"' "$q" && [ "$(grep -o ' id="content"' "$q" | wc -l | tr -d ' ')" = 1 ] \
  && pass "attack: a heading named Content gets #content-1, the page's own #content stays unique" || fail "fixed id collision" "$(grep -o '<h2 id="content[^"]*"' "$q")"

# no page of the site loads anything from another site (a link to one is fine; the API reference is Dokka's)
third() { # <name> <html>
  local d="$tmp/third-$1"; cp -R "$out" "$d"; printf '%s\n' "$2" > "$d/0.3.0/guide/extra.html"
  local msg; msg="$("${site[@]}" check "$d" 2>/dev/null)" && { fail "negative_thirdParty_$1: check passed"; return; }
  case "$msg" in *"extra.html: <"*"from another site"*|*"extra.html: <base>"*) pass "negative_thirdParty_$1 fails the check" ;;
    *) fail "negative_thirdParty_$1: failed for another reason" "$msg" ;; esac
}
third script '<html><body><script src="https://cdn.example/x.js"></script></body></html>'
third style '<html><head><link rel="stylesheet" href="//fonts.example/a.css"></head></html>'
third image '<html><body><img src="https://img.example/a.png" alt=""></body></html>'
third srcset '<html><body><img src="a.png" srcset="a.png 1x, https://img.example/b.png 2x" alt=""></body></html>'
third sourceSrcset '<html><body><picture><source srcset="//img.example/b.webp"><img src="a.png" alt=""></picture></body></html>'
third base '<html><head><base href="./"></head><body></body></html>'
third svgUse '<html><body><svg><use href="https://x.example/s.svg#i"/></svg></body></html>'
third svgXlink '<html><body><svg><image xlink:href="https://x.example/a.png"/></svg></body></html>'
third poster '<html><body><video src="v.mp4" poster="https://x.example/p.png"></video></body></html>'
third inputImage '<html><body><input type="image" src="https://x.example/b.png" alt="go"></body></html>'
third track '<html><body><video src="v.mp4"><track src="//x.example/t.vtt"></video></body></html>'
third ping '<html><body><a href="a.html" ping="https://x.example/p">a</a></body></html>'
third styleAttr '<html><body><p style="background: url(https://x.example/a.png)">a</p></body></html>'
third styleEscaped '<html><body><p style="background: url(\68 ttps://x.example/a.png)">a</p></body></html>'
third styleImport '<html><head><style>@import "https://x.example/a.css";</style></head></html>'
third styleUrl "<html><head><style>body { background: url('//x.example/a.png') }</style></head></html>"
third leadingSpace '<html><body><img src=" //x.example/a.png" alt=""></body></html>'
third backslash '<html><body><img src="\\x.example/a.png" alt=""></body></html>'
third tabInScheme '<html><body><img src="ht&#9;tps://x.example/a.png" alt=""></body></html>'
cp -R "$out" "$tmp/third-landing"; printf '<html><body><iframe src="https://x.example/"></iframe></body></html>\n' > "$tmp/third-landing/index.html"
if "${site[@]}" check "$tmp/third-landing" >/dev/null 2>&1; then fail "negative_thirdParty_landingFrame: check passed"; else pass "negative_thirdParty_landingFrame fails the check"; fi
cp -R "$out" "$tmp/third-ok"
printf '<html><head><link rel="alternate" hreflang="en" href="https://kuicksilver.github.io/kuicksilver/0.3.0/x.html"><link rel="canonical" href="https://kuicksilver.github.io/x"></head><body><a href="https://example.com/">out</a></body></html>\n' > "$tmp/third-ok/0.3.0/guide/extra.html"
printf '<html><body><script src="https://cdn.example/dokka.js"></script></body></html>\n' > "$tmp/third-ok/0.3.0/api/mod/dokka.html"
printf '<html><body><img src="data:image/png;base64,AA==" srcset="a.png 1x, b.png 2x" alt=""><p style="background: url(a.png)">x</p></body></html>\n' > "$tmp/third-ok/0.3.0/guide/extra2.html"
: > "$tmp/third-ok/0.3.0/guide/a.png"; : > "$tmp/third-ok/0.3.0/guide/b.png"
if "${site[@]}" check "$tmp/third-ok" >/dev/null 2>&1; then pass "negative control: links, alternate and canonical addresses, data: and relative srcset/url(), the API reference's own scripts pass"
else fail "negative control: links, alternate and canonical addresses, the API reference" "$("${site[@]}" check "$tmp/third-ok" 2>&1 | head -3)"; fi
ok=1; while IFS= read -r f; do grep -Eq '<(script|img|iframe)[^>]* src="(https?:)?//' "$f" && ok=0; done < <(find "$out" -name '*.html' -not -path '*/api/*')
[ $ok = 1 ] && pass "no generated page loads a script, image or frame by an absolute URL" || fail "absolute resource URL in a generated page"

if build v0.3.0 v0.3.0 "$tmp/neg3"; then fail "negative_badVersion: a 'v' prefix was accepted"; else pass "negative_badVersion is refused"; fi
mkdir -p "$tmp/neg4/notaversion"
if "${site[@]}" index "$tmp/neg4" >/dev/null 2>&1; then fail "negative_noVersion: index passed"; else pass "negative_noVersion: index refuses a site without versions"; fi

# the API ratchet (tools/docs/api-baseline.properties): counts equal to the baseline, internal declarations without pages
rat="$tmp/rat"; mkdir -p "$rat"; build 0.3.0 v0.3.0 "$rat"
quic="$rat/0.3.0/api/kuicksilver-quic/io.kuicksilver.quic"; mkdir -p "$quic/-quic-connection"
printf '<html><body>public</body></html>\n' > "$quic/-quic-connection/index.html"
printf ':m a/B/\n:m a/C/\n:m a/B/\n' > "$tmp/undoc.txt"   # two declarations, one reported twice
printf '# comment\nundocumented=2\napi-broken-links=1\n' > "$tmp/base.properties"
src="$tmp/src/kuicksilver-quic/src/commonMain/kotlin"; mkdir -p "$src"
{
  printf 'package io.kuicksilver.quic\n\n@InternalKuicksilverApi\npublic object NullCryptoProvider\n\n'
  printf '@InternalKuicksilverApi public fun withLiteralHost(): Unit = Unit\n\n'
  printf '/** Public, with an internal factory function of the same name: one page for both, not checked. */\n'
  printf 'public class QuicConnection\n\n@InternalKuicksilverApi\n@Suppress("FunctionName")\n'
  printf 'public fun QuicConnection(): QuicConnection = QuicConnection()\n'
} > "$src/Internal.kt"
ratchet() { "${site[@]}" check "$1" --version 0.3.0 --baseline "$2" --undocumented "$3" --sources "$tmp/src" >/dev/null 2>&1; }
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then pass "ratchet passes at the baseline"; else fail "ratchet at the baseline"; fi
if "${site[@]}" check "$rat" --version 0.3.0 --baseline "$tmp/base.properties" 2>&1 | grep -q 'api-broken-links is 1 (baseline 1)'; then
  pass "a broken API link is counted once per page and target"; else fail "API link count"; fi
sed 's/^undocumented=2/undocumented=5/' "$tmp/base.properties" > "$tmp/high.properties"
if ratchet "$rat" "$tmp/high.properties" "$tmp/undoc.txt"; then fail "negative_undocumentedBelowBaseline: check passed"; else pass "negative_undocumentedBelowBaseline fails (the line must be lowered)"; fi
printf ':m a/D/\n' >> "$tmp/undoc.txt"
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then fail "negative_undocumentedAboveBaseline: check passed"; else pass "negative_undocumentedAboveBaseline fails the check"; fi
printf ':m a/B/\n:m a/C/\n' > "$tmp/undoc.txt"
sed 's/^api-broken-links=1/api-broken-links=0/' "$tmp/base.properties" > "$tmp/zero.properties"
if ratchet "$rat" "$tmp/zero.properties" "$tmp/undoc.txt"; then fail "negative_apiLinksAboveBaseline: check passed"; else pass "negative_apiLinksAboveBaseline fails the check"; fi
: > "$tmp/empty.txt"
if ratchet "$rat" "$tmp/base.properties" "$tmp/empty.txt"; then fail "negative_noUndocumentedParsed: check passed"; else pass "negative_noUndocumentedParsed fails the check"; fi
printf 'undocumented=2\n' > "$tmp/nokey.properties"
if { "${site[@]}" check "$rat" --version 0.3.0 --baseline "$tmp/nokey.properties" --undocumented "$tmp/undoc.txt" 2>&1 || true; } | grep -q "has no 'api-broken-links=' line"; then
  pass "negative_missingBaselineKey is named"; else fail "negative_missingBaselineKey"; fi
mkdir -p "$quic/-null-crypto-provider"; printf '<html><body>internal</body></html>\n' > "$quic/-null-crypto-provider/index.html"
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then fail "negative_internalClassHasPage: check passed"; else pass "negative_internalClassHasPage fails the check"; fi
rm -r "$quic/-null-crypto-provider"
printf '<html><body>internal</body></html>\n' > "$quic/with-literal-host.html"
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then fail "negative_internalFunctionHasPage: check passed"; else pass "negative_internalFunctionHasPage fails the check"; fi
rm "$quic/with-literal-host.html"
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then pass "ratchet passes again without the internal pages"; else fail "ratchet after removing the internal pages"; fi
printf '<html><body><span>&lt;ERROR CLASS&gt; ERROR CLASS: Symbol not found for X</span></body></html>\n' > "$rat/0.3.0/api/mod/error.html"
if ratchet "$rat" "$tmp/base.properties" "$tmp/undoc.txt"; then fail "negative_errorClass: check passed"; else pass "negative_errorClass fails the check"; fi
if "${site[@]}" check "$rat" --baseline "$tmp/base.properties" >/dev/null 2>&1; then fail "negative_baselineWithoutVersion: accepted"; else pass "negative_baselineWithoutVersion is refused"; fi

# the RFC section (tools/docs/rfc_blocks.py): pages from a compliance JSON, a static status filter, links at the ref
cat > "$tmp/rfc.json" <<'EOF'
{"schema": 1, "levels": [], "statuses": ["done", "partial", "open", "n-a"], "unmigrated": [{"file": "docs/spec/rfc/9001.md", "rfc": "RFC 9001", "title": "RFC 9001 — TLS"}],
 "notes": [{"file": "docs/spec/rfc/1.md", "rfc": "RFC 1", "title": "RFC 1 — Test `x_1`", "counts": {"done": 1, "partial": 1, "open": 0, "n-a": 0},
  "sections": [{"anchor": "s1", "heading": "§1 — one", "status": "🔶", "since": "0.3.0", "summary": "One."}],
  "requirements": [
   {"id": "r-1-a", "section": "s1", "clause": "§1", "level": "MUST", "req": "It decodes <script>alert(1)</script> `frames`.", "status": "done", "since": "0.3.0",
    "code": [{"path": "kuicksilver-x/src/commonMain/kotlin/x/Codec.kt", "symbol": "Codec.decode"}], "tests": [{"name": "ATest.alpha", "files": ["kuicksilver-x/src/commonTest/kotlin/x/ATest.kt"]},
              {"name": "ATest.negative_aLongName", "files": ["kuicksilver-x/src/commonTest/kotlin/x/ATest.kt"]},
              {"name": "bareOne", "files": ["kuicksilver-x/src/commonTest/kotlin/x/BTest.kt"]}], "verify": ["interop"], "open": "none"},
   {"id": "r-1-b", "section": "s1", "clause": "§1.1", "level": "SHOULD", "req": "It times out.", "status": "partial", "since": "0.3.0",
    "code": [{"path": "kuicksilver-x/src/commonMain/kotlin/x/Codec.kt", "symbol": ""}], "tests": [], "verify": [], "open": "the 15 s timer"}]}]}
EOF
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/rfc" --rfc "$tmp/rfc.json" 2>/dev/null
rp="$tmp/rfc/0.3.0/rfc"
python3 -I -B -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("s", sys.argv[1]); s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)
t = s.rfc_targets(sys.argv[2]); assert t["1"] == [(["1"], "r-1-a"), (["1.1"], "r-1-b")], t
got = s.link_rfcs("<p>See RFC 1 section 1.1, RFC 1 §1, RFC 2, <code>RFC 1</code> and <a href=x>RFC 1</a>.</p><h2>RFC 1</h2>", t)
want = ("<p>See <a class=\"rfc\" href=\"../rfc/1.html#r-1-b\">RFC 1 section 1.1</a>, <a class=\"rfc\" href=\"../rfc/1.html#r-1-a\">RFC 1 §1</a>, "
        "RFC 2, <code>RFC 1</code> and <a href=x>RFC 1</a>.</p><h2>RFC 1</h2>")
assert got == want, got
assert s.link_rfcs("<p>RFC 1</p>", {}) == "<p>RFC 1</p>" and s.rfc_targets(sys.argv[2] + ".none") == {}
' tools/docs/site.py "$tmp/rfc.json" \
  && pass "guide text RFC NNNN links its RFC page (a section to its first requirement), not inside links, code or headings" \
  || fail "guide RFC links"
grep -q '<tr class="s-done l-must" id="r-1-a">' "$rp/1.html" && grep -q '<tr class="s-partial l-should" id="r-1-b">' "$rp/1.html" \
  && grep -q '<input type="radio" name="rfc-f" id="f-partial"><label class="chip" for="f-partial">partial (1)</label>' "$rp/1.html" \
  && grep -q '<input type="radio" name="rfc-l" id="l-should"><label class="chip" for="l-should">SHOULD (1)</label>' "$rp/1.html" \
  && grep -q '#f-partial:checked ~ table tbody tr:not(.s-partial)' "$rp/1.html" && grep -q '#l-may:checked ~ table tbody tr:not(.l-may)' "$rp/1.html" \
  && pass "rfc: a row per requirement with its status and level classes, status and level filters of style only" || fail "rfc note page"
grep -q '<table class="rfc-req sortable" data-filtered="rfc">' "$rp/1.html" && grep -q '<input type="search" data-filter="rfc"' "$rp/1.html" \
  && grep -q 'each("table.sortable"' "$rp/1.html" && grep -q 'aria-sort' "$rp/1.html" \
  && pass "rfc: the requirements table sorts by column and filters by text (the shared table script)" || fail "rfc sortable"
grep -q 'href="https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/kuicksilver-x/src/commonMain/kotlin/x/Codec.kt"' "$rp/1.html" \
  && grep -q '<a href="https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/kuicksilver-x/src/commonTest/kotlin/x/ATest.kt"><code>ATest</code></a> (2)<ul class="names"><li><code>alpha</code></li><li><code>negative_<wbr>a<wbr>Long<wbr>Name</code></li></ul>' "$rp/1.html" \
  && grep -q 'x/BTest.kt"><code>BTest</code></a> (1)<ul class="names"><li><code>bare<wbr>One</code></li>' "$rp/1.html" \
  && grep -q '<a href="https://github.com/kuicksilver/kuicksilver/blob/v0.3.0/kuicksilver-x/src/commonMain/kotlin/x/Codec.kt" title="[^"]*"><code>Codec.kt</code></a>: <code title="Codec.decode">decode</code>' "$rp/1.html" \
  && grep -q '<strong>Open:</strong> the 15 s timer' "$rp/1.html" \
  && grep -q '<td class="clause" data-sort="s001.001"><a href="#r-1-b">§1.1</a></td>' "$rp/1.html" && grep -q '<td class="req"><details><summary><span class="line">' "$rp/1.html" && grep -q '<td class="n" data-sort="0003001">1 code · 3 tests</td>' "$rp/1.html" \
  && grep -q '<p class="expand" hidden><button type="button" data-details="open">Expand all</button>' "$rp/1.html" && grep -q 'p.expand' "$rp/1.html" \
  && pass "rfc: one line per requirement with a counts chip; details on demand: code by file, tests by class (a bare name under its file's class), names that break at humps; expand all" \
  || fail "rfc links and details"
grep -q '&lt;script&gt;alert(1)&lt;/script&gt; <code>frames</code>' "$rp/1.html" && ! grep -q '<script>alert' "$rp/1.html" \
  && grep -q '<a href="../guide/index.html" aria-current="true">Guide</a>' "$rp/1.html" && grep -q '<a href="../guide/index.html" aria-current="true">Guide</a>' "$rp/index.html" \
  && pass "attack: a requirement's text is escaped, its code spans kept; its page marks Guide in the header, whose Reference group lists it" || fail "rfc escaping"
grep -q '<a href="1.html">RFC 1 — Test <code>x_1</code></a>' "$rp/index.html" && grep -q '<h1>RFC 1 — Test <code>x_1</code></h1>' "$rp/1.html" && grep -q 'blob/v0.3.0/docs/spec/rfc/9001.md' "$rp/index.html" \
  && grep -q '<div class="rfc-bar" role="img" aria-label="1 done, 1 partial, 0 open, 0 not applicable" [^>]*><span class="b-done" style="width:50.0%"></span><span class="b-partial" style="width:50.0%"></span></div>' "$rp/index.html" \
  && grep -q '<table class="rfc-index sortable" data-filtered="rfc-index">' "$rp/index.html" && grep -q 'id="f-open"' "$rp/index.html" \
  && cmp -s "$tmp/rfc.json" "$rp/rfc-compliance.json" \
  && pass "rfc: the index lists migrated notes and links the others on GitHub; the JSON is published" || fail "rfc index"
python3 -I -B -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("rb", sys.argv[1]); rb = importlib.util.module_from_spec(spec); spec.loader.exec_module(rb)
order = ["§2", "§10.2", "§10.10", "§A", "§A.2, RFC 9000 §5", "§B.1", "threat model"]
assert sorted(order[::-1], key=rb.clause_key) == order, sorted(order[::-1], key=rb.clause_key)
assert rb.clause_key("§1.1") == "s001.001" and rb.clause_key("§A.2, RFC 9000 §5") == "tA.002"' tools/docs/rfc_blocks.py \
  && pass "rfc: a clause sorts by its first section number, an appendix after the sections, by its own number" || fail "rfc clause_key"
# level none (a statement of the RFC without a BCP 14 keyword): its row, its chip and its badge say "no keyword"
python3 -I -B -c 'import json, sys; d = json.load(open(sys.argv[1])); r = dict(d["notes"][0]["requirements"][0], id="r-1-c", level="none", req="Users are free to.")
d["notes"][0]["requirements"].append(r); d["notes"][0]["counts"]["done"] = 2; json.dump(d, open(sys.argv[2], "w"))' "$tmp/rfc.json" "$tmp/rfc-none.json"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/rfcnone" --rfc "$tmp/rfc-none.json" 2>/dev/null
grep -q '<tr class="s-done l-none" id="r-1-c">' "$tmp/rfcnone/0.3.0/rfc/1.html" \
  && grep -q '<input type="radio" name="rfc-l" id="l-none"><label class="chip" for="l-none">no keyword (1)</label>' "$tmp/rfcnone/0.3.0/rfc/1.html" \
  && grep -q '<span class="badge-lv">no keyword</span>' "$tmp/rfcnone/0.3.0/rfc/1.html" \
  && grep -q '#l-none:checked ~ table tbody tr:not(.l-none)' "$tmp/rfcnone/0.3.0/rfc/1.html" \
  && pass "rfc: level none shows as no keyword in its row, chip and badge, and filters like the others" || fail "rfc level none"
rm -rf "$tmp/rfcnone"
grep -q '<!--ksl:vlink:interop--><!--/ksl:vlink-->' "$rp/1.html" && pass "rfc: no verify link while the version has no verify pages" \
  || fail "rfc verify link before verify"
mkdir -p "$tmp/rfc/0.3.0/verify"; printf '<html><body>v</body></html>\n' | tee "$tmp/rfc/0.3.0/verify/index.html" > "$tmp/rfc/0.3.0/verify/interop.html"
printf '<html lang="en"><body><p><!--ksl:slink:rfc--><!--/ksl:slink--></p></body></html>\n' > "$tmp/rfc/0.3.0/verify/rfc.html"
"${site[@]}" index "$tmp/rfc" 2>/dev/null
grep -q '<!--ksl:slink:rfc--><a class="slink" href="../rfc/index.html">Every requirement with its code and tests: the RFC compliance pages</a>' "$tmp/rfc/0.3.0/verify/rfc.html" \
  && pass "rfc: the verify RFC summary links the RFC compliance pages" || fail "verify rfc summary link"
mkdir -p "$tmp/rfc/dev/ru/verify"; printf '<html><body>d</body></html>\n' > "$tmp/rfc/dev/ru/verify/interop.html"
mkdir -p "$tmp/rfc/0.3.0/ru/verify"; printf '<html lang="ru"><body><p class="prov">x <!--ksl:slink:dev--><!--/ksl:slink--></p></body></html>\n' \
  | tee "$tmp/rfc/0.3.0/ru/verify/interop.html" > "$tmp/rfc/0.3.0/ru/verify/sizes.html"
"${site[@]}" index "$tmp/rfc" 2>/dev/null
grep -q '<!--ksl:slink:dev--><a class="slink" href="../../../dev/ru/verify/interop.html">Самые свежие результаты, ветка main (dev)</a>' "$tmp/rfc/0.3.0/ru/verify/interop.html" \
  && grep -q '<!--ksl:slink:dev--><!--/ksl:slink-->' "$tmp/rfc/0.3.0/ru/verify/sizes.html" \
  && pass "verify page without a run links the same page of dev, where dev has it" || fail "verify dev link"
rm -rf "$tmp/rfc/dev" "$tmp/rfc/0.3.0/ru"; "${site[@]}" index "$tmp/rfc" 2>/dev/null
grep -q '<!--ksl:vlink:interop--><a class="vlink" href="../verify/interop.html">interop results</a><!--/ksl:vlink-->' "$rp/1.html" \
  && "${site[@]}" check "$tmp/rfc" >/dev/null 2>&1 \
  && grep -q '"u":"rfc/1.html"' "$tmp/rfc/0.3.0/search-index.js" \
  && pass "rfc: index links the verify page once it exists, every link resolves, search finds the RFC pages" \
  || fail "rfc verify link and landing"
"${site[@]}" build --version 0.3.0 --ref v0.3.0 --api "$tmp/api" --guide "$repo/docs/guide" --out "$tmp/rfc-none" --rfc "$tmp/missing.json" 2>/dev/null
[ ! -e "$tmp/rfc-none/0.3.0/rfc" ] && "${site[@]}" check "$tmp/rfc-none" >/dev/null 2>&1 \
  && pass "negative_noRfcData: no RFC section, and no page links one" || fail "negative_noRfcData"

if [ -n "$had_cache" ] || [ ! -d tools/docs/__pycache__ ]; then pass "no __pycache__ written into tools/docs"; else fail "__pycache__ in tools/docs"; fi
[ "$fails" -eq 0 ] && { echo "site-test.sh: all passed"; exit 0; }
echo "site-test.sh: $fails failed"; exit 1
