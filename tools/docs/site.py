# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""Documentation site builder, called by tools/docs/site.sh (read its header first).

  site.py build --version V --ref R --api DIR --guide DIR --out OUT [--date DATE]
      OUT/V/api/     a copy of the Dokka HTML in DIR
      OUT/V/guide/   DIR/*.md rendered to HTML (markdown-it-py, tools/docs/requirements.txt), in the groups and order of
                     DIR/nav.toml (every page in exactly one group, or the build fails); code blocks highlighted here,
                     at build time
      OUT/V/version.json  the version and DATE (its commit date, shown on the landing page)
      OUT/V/rfc/     the RFC compliance pages, from docs/spec/rfc-compliance.json of this checkout (--rfc another file;
                     tools/docs/rfc_blocks.py makes it): an index with the counts per note and one page per note with a
                     row per requirement, a status filter (style only, no script) and links to the code and tests at R;
                     the JSON itself beside them. Without the file (an older tag) there is no RFC section
      then everything `index` does, so building into a copy of the published site adds a version and keeps the others
  site.py build ... --dir dev --snapshot SHA --snapshot-date DATE
                     the development snapshot of a commit on main instead of a release: built into OUT/dev/, with a banner
                     "development snapshot of <sha>, not a release" on every guide and API page and OUT/dev/snapshot.json
                     (the commit and its date) for the landing page
  site.py index OUT  recomputes what depends on every version in OUT (the Pages workflow, after it put a newly built
                     version into the published site):
                       OUT/<dir>/index.html         a redirect to the version's guide, for every version and dev
                       the version switcher and the "How we verify" link in the header of every generated page (between
                       <!--ksl:versions--> and <!--ksl:verify--> markers; a page without them is left alone)
                       OUT/<dir>/search-index.js    the search index of the version (guide and "How we verify" pages:
                                                    title, headings, first paragraph), read by the page's own script
                       OUT/latest/                  a copy of the newest final release; without one the newest
                                                    prerelease, without one the development snapshot (dev), without
                                                    one the newest -SNAPSHOT build
                       OUT/index.html               the landing page
                       the version in the install snippets of every guide page, whatever its Markdown says: a release's
                       own version, elsewhere the one of tools/docs/published-version; and the corrections of
                       tools/docs/corrections.json to pages of tags that cannot change any more
  site.py check OUT [--version V --baseline FILE [--undocumented FILE] [--sources REPO]]
                     every relative link and image of the landing and guide pages under OUT must resolve to a file (and,
                     into a guide page, to one of its anchors), no page but the API reference may load a script,
                     style sheet, image or frame from another site, every install snippet must name the version of its
                     pages (or the published one), and no page may call its own version unpublished; exit 1 with one
                     line per problem. Broken links
                     inside the Dokka output are listed on stderr; with --baseline, their number in OUT/V/api and the
                     number of undocumented declarations must equal the baseline, and with --sources no top-level
                     @InternalKuicksilverApi declaration of the sources may have a page; an ERROR CLASS in an API
                     page fails it
The pages need no script: the search box, the copy buttons and the collapsing of the sidebar on a phone are added by a
small script inside each page (SCRIPT below), which loads nothing from another site.
"""
import argparse
import fnmatch
import glob
import html
import json
import os
import posixpath
import re
import shutil
import sys
import unicodedata
from html.parser import HTMLParser
from urllib.parse import unquote


def _release_version():
    """tools/release/version.py: the one version grammar of the release tools, the workflows and the site."""
    if "ksl_version" not in sys.modules:
        import importlib.util
        sys.dont_write_bytecode = True
        spec = importlib.util.spec_from_file_location(
            "ksl_version", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "release", "version.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["ksl_version"] = mod
    return sys.modules["ksl_version"]


REPO = "https://github.com/kuicksilver/kuicksilver"
DEV = "dev"   # the directory of the development snapshot (the current main), beside the release versions
# X.Y.Z, X.Y.Z-alphaN, -betaN, -rcN or X.Y.Z-SNAPSHOT: the one version grammar, tools/release/version.py
VERSION = _release_version().VERSION
version_key = _release_version().version_key
NAV = "nav.toml"   # the guide's sidebar groups, in the guide directory
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
# a marker line of tools/check/guide-sync.sh inside a code block: for the check, noise for a reader of the site
GUIDE_MARKER = re.compile(r"^[ \t]*//[ \t]*guide:[a-z0-9-]+:[A-Za-z0-9_-]+(?:[ \t]*\([^)\n]*\))?[ \t]*\n", re.M)
# the parts of a generated page that depend on the other versions in the site, rewritten by `index`
REGION = re.compile(r"<!--ksl:(versions|start|verify|changelog)-->.*?<!--/ksl:\1-->", re.S)
# a link of an RFC page to a "How we verify" page, written by `index` when the version has that page
VLINK = re.compile(r"<!--ksl:vlink:([a-z]+)-->.*?<!--/ksl:vlink-->", re.S)
# a link of a "How we verify" page to a guide page, written by `index` when the version has that guide page
GLINK = re.compile(r"<!--ksl:glink:([a-z0-9-]+)-->.*?<!--/ksl:glink-->", re.S)
# a link of a generated page to another part of the site, written by `index` when that part is there: "rfc" the RFC
# compliance index of the version, "dev" the same page of the development build (for a page without data)
SLINK = re.compile(r"<!--ksl:slink:([a-z]+)-->.*?<!--/ksl:slink-->", re.S)
SEARCH_INDEX = "search-index.js"
QUICKSTART = "guide/quickstart.html"
CHANGELOG = "guide/changelog.html"
RFC_INDEX = "../rfc/index.html"   # from a guide page
ANCHOR_MAP = "anchors.json"   # guide/anchors.json: {page: {anchor: part}} of the pages split into parts (nav.toml [[split]])
# the labels of the shared header and script; tools/docs/verify.py passes its translations (tools/docs/messages)
LABELS = {"nav.start": "Get started", "nav.guide": "Guide", "nav.api": "API", "nav.verify": "Verification",
          "nav.changelog": "Changelog", "nav.skip": "Skip to content",
          "nav.search": "Search the guide", "ui.copy": "Copy", "ui.copied": "Copied", "ui.noresults": "No results",
          "ui.searchfailed": "The search did not load. Reload the page, or type again to retry.",
          "nav.missing": "without this page",
          "ui.anchor": "Link to this section", "nav.version": "Version", "nav.versions": "Versions",
          "nav.allVersions": "All versions", "badge.final": "final", "badge.prerelease": "prerelease",
          "badge.snapshot": "snapshot", "badge.dev": "dev", "badge.latest": "latest",
          "nav.groupDev": "Development builds", "nav.groupPre": "Newest prerelease", "nav.groupRel": "Releases",
          "nav.groupThis": "This page", "nav.guidePage": "The platform list in the guide",
          "nav.rfcIndex": "Every requirement with its code and tests: the RFC compliance pages",
          "nav.devData": "The newest results, of the main branch (dev)", "nav.devOf": "main at", "nav.newer": "Latest release:"}
# the ids every guide page has besides its headings' (a heading's anchor never takes one: it gets a -1 suffix instead)
FIXED_IDS = {"content", "toc-title", "ksl-search", "ksl-q", "ksl-results"}
_LANG_LABELS = {}


def labels_for(lang):
    """The labels of LABELS in a page's language (tools/docs/messages, through tools/docs/i18n.py); English for a
    language it does not have."""
    if not _LANG_LABELS:
        import importlib.util
        sys.dont_write_bytecode = True
        here = os.path.dirname(os.path.abspath(__file__))
        spec = importlib.util.spec_from_file_location("ksl_i18n_site", os.path.join(here, "i18n.py"))
        i18n = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(i18n)
        try:
            langs = i18n.load(os.path.join(here, "messages"))
        except (i18n.MessageError, OSError, ValueError) as e:
            sys.exit(f"site.py: tools/docs/messages: {e}")
        _LANG_LABELS.update({code: {k: m(k) for k in LABELS} for code, m in langs.items()})
    return _LANG_LABELS.get(lang, LABELS)

STYLE = """
:root { --bg: #ffffff; --fg: #1b1f23; --muted: #59626b; --line: #d6dbe0; --code: #f4f6f7; --link: #005c87; --hi: #e9eef1;
  --k: #1b1f23; --s: #005c87; --c: #59626b; --n: #005c87; --a: #59626b; --p: #1b1f23; --v: #005c87; --t: #1b1f23; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #14171a; --fg: #e3e7ea; --muted: #9aa4ad; --line: #353c43; --code: #1d2226; --link: #72bfe4; --hi: #283037;
    --k: #e3e7ea; --s: #72bfe4; --c: #9aa4ad; --n: #72bfe4; --a: #9aa4ad; --p: #e3e7ea; --v: #72bfe4; --t: #e3e7ea; }
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI",
  "Noto Sans", Helvetica, Arial, sans-serif; }
a { color: var(--link); }
:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.skip { position: absolute; left: -9999px; top: 8px; z-index: 30; background: var(--bg); padding: 8px 12px; border: 2px solid var(--link); }
.skip:focus { left: 16px; }
/* one grid for every page: the header, the sidebar (on the landing page the section headings) and the text start at the same
   x, also in a window wider than the page */
header { border-bottom: 1px solid var(--line); padding: 10px max(24px, calc((100% - 1440px) / 2 + 24px)); display: flex;
  gap: 8px 20px; flex-wrap: wrap; align-items: center; }
header .name { font-weight: 600; font-size: 18px; color: var(--fg); text-decoration: none; }
header .version, details.versions summary { color: var(--muted); font-size: 14px; }
header nav.site { display: flex; flex-wrap: wrap; gap: 4px 16px; }
header nav.site a { color: var(--fg); text-decoration: none; }
header nav.site a:hover { color: var(--link); text-decoration: underline; }
header nav.site a[aria-current] { font-weight: 600; text-decoration: underline; text-decoration-thickness: 2px; text-underline-offset: 6px; }
details.versions { position: relative; }
details.versions summary { cursor: pointer; }
details.versions ul { position: absolute; z-index: 20; top: calc(100% + 4px); left: 0; min-width: 240px; max-height: 70vh;
  overflow: auto; margin: 0; padding: 4px 0; list-style: none; background: var(--bg); border: 1px solid var(--line);
  border-radius: 6px; box-shadow: 0 8px 24px rgba(0, 0, 0, .2); }
details.versions li a { display: flex; gap: 8px; align-items: center; padding: 4px 12px; text-decoration: none; }
details.versions li a[aria-current] { background: var(--hi); font-weight: 600; }
details.versions li.group .group-label { display: block; color: var(--muted); font-size: 13px; padding: 6px 12px 2px; }
details.versions ul ul { position: static; min-width: 0; max-height: none; overflow: visible; padding: 0; border: 0;
  border-radius: 0; box-shadow: none; }
details.versions summary .badge { display: none; }
details.versions summary .devof { margin-left: 4px; }
header a.newer { font-size: 13px; border: 1px solid #d4a72c; border-radius: 6px; padding: 1px 8px; text-decoration: none; }
details.versions li.all { border-top: 1px solid var(--line); margin-top: 4px; padding-top: 4px; }
.badge { font-size: 14px; color: var(--muted); white-space: nowrap; }
.badge:has(+ .badge)::after { content: ","; } td .badge { font-size: inherit; color: inherit; }
.search { position: relative; margin-left: auto; }
.search input { font: inherit; font-size: 14px; width: 240px; max-width: 100%; padding: 4px 8px; color: var(--fg);
  background: var(--bg); border: 1px solid var(--muted); border-radius: 4px; }
.results { position: absolute; z-index: 20; right: 0; top: calc(100% + 4px); width: min(480px, 92vw); max-height: 70vh;
  overflow: auto; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; box-shadow: 0 8px 24px rgba(0, 0, 0, .2); }
.results ul { list-style: none; margin: 0; padding: 4px 0; }
.results a { display: block; padding: 6px 12px; color: var(--fg); text-decoration: none; }
.results a:hover, .results a:focus { background: var(--hi); }
.results .sub { display: block; color: var(--muted); font-size: 90%; }
.results p { margin: 0; padding: 8px 12px; color: var(--muted); }
.layout { display: flex; max-width: 1440px; margin: 0 auto; }
nav.pages { flex: 0 0 250px; padding: 16px 16px 120px; border-right: 1px solid var(--line); position: sticky; top: 0; align-self: flex-start;
  max-height: 100vh; overflow: auto; font-size: 15px; }
nav.pages summary { display: none; }
nav.pages details:not([open]) > summary { display: list-item; cursor: pointer; font-weight: 600; }
/* closed in the page: a phone without the script gets the button, not the whole list above the text. A wide window shows the
   list all the same (without ::details-content in the browser: the button, or the script opens it) */
@supports selector(::details-content) { @media (min-width: 761px) {
  nav.pages details:not([open]) > summary { display: none; }
  nav.pages details::details-content { content-visibility: visible; } } }
nav.pages ul { list-style: none; padding: 0; margin: 0; }
nav.pages ul.sub { margin-left: 12px; border-left: 1px solid var(--line); font-size: 0.95em; }
.part-of { color: var(--muted); font-size: 0.9em; margin-bottom: -8px; }
p.first a { font-weight: 600; }
nav.parts-short p { background: var(--code); border-left: 3px solid var(--link); padding: 6px 10px; border-radius: 0 6px 6px 0; }
ul.parts > li { margin-bottom: 8px; } ul.parts > li > a { font-weight: 600; } ul.parts ul { margin-top: 2px; }
nav.pages li { margin: 2px 0; }
nav.pages a { display: block; padding: 2px 8px; border-radius: 4px; color: var(--muted); text-decoration: none; overflow-wrap: anywhere; }
nav.pages a:hover { color: var(--link); }
nav.pages a[aria-current], nav.pages .current a { background: var(--hi); color: var(--fg); font-weight: 600; }
nav.pages .group { display: block; margin: 20px 0 4px; padding: 0 8px; font-size: 14px; font-weight: 600; }
main { flex: 1 1 auto; min-width: 0; padding: 16px 32px 48px; overflow-wrap: break-word; container-type: inline-size; }
/* a line of text stays readable whatever the window: tables alone take the whole column */
main > :is(h1, h2, h3, h4, p, ul, ol, dl, pre, blockquote, .codeblock, .pager) { max-width: 760px; }
/* the landing page: a row per section, its heading where the guide has its sidebar */
main.landing { max-width: 1440px; margin: 0 auto; padding: 0 24px 64px; }
main.landing > section { display: grid; grid-template-columns: 226px minmax(0, 760px); gap: 0 32px; max-width: none;
  padding: 32px 0; border-top: 1px solid var(--line); }
main.landing > section:first-child { border-top: 0; padding-top: 48px; }
main.landing > section > div { grid-column: 2; }
main.landing > section > div > :first-child { margin-top: 0; } main.landing > section > div > :last-child { margin-bottom: 0; }
main.landing h1 { font-size: 30px; line-height: 1.3; letter-spacing: -.01em; }
main.landing h2 { font-size: 18px; line-height: 26px; margin: 0; }
main.landing table { display: table; width: 100%; } main.landing th, main.landing td { border: 0; border-bottom: 1px solid var(--line); padding: 8px 16px 8px 0; }
main.landing tr > :last-child { padding-right: 0; } main.landing tbody tr:last-child > * { border-bottom: 0; }
main.landing thead th { color: var(--muted); font-size: 14px; font-weight: 400; padding-top: 0; }
main.landing dd code { background: none; padding: 0; }
p.note { color: var(--muted); }
dl.links { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 10px 16px; margin: 16px 0 0; }
dl.links.wide { grid-template-columns: 260px minmax(0, 1fr); } dl.links dt { font-weight: 600; } dl.links dd { margin: 0; }
nav.lang { display: flex; gap: 12px; font-size: 14px; }
nav.lang a[aria-current] { color: var(--fg); text-decoration: none; }
aside.toc { flex: 0 0 230px; padding: 24px 16px; position: sticky; top: 0; align-self: flex-start; max-height: 100vh;
  overflow: auto; font-size: 14px; }
aside.toc .title { font-weight: 600; margin: 0 0 8px; }
aside.toc ul { list-style: none; padding: 0; margin: 0; }
aside.toc li.h3 { padding-left: 12px; }
aside.toc a { display: block; padding: 2px 0; color: var(--muted); text-decoration: none; overflow-wrap: anywhere; }
aside.toc a:hover { color: var(--link); }
pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 85%; }
pre { background: var(--code); padding: 12px 16px; overflow-x: auto; border-radius: 6px; }
pre code { font-size: inherit; }
:not(pre) > code { background: var(--code); padding: 0.1em 0.3em; border-radius: 4px; }
.codeblock { position: relative; }
.copy { position: absolute; top: 6px; right: 6px; font-family: inherit; font-size: 12px; line-height: 1.5; padding: 2px 8px; color: var(--muted); background: var(--bg);
  border: 1px solid var(--line); border-radius: 4px; cursor: pointer; opacity: 0; }
.codeblock:hover .copy, .copy:focus, .fits .copy { opacity: 1; }
/* always visible on a touch screen or a narrow page: in a strip of its own above the code (.clip: HEAD_SCRIPT, so the
   strip is there from the first paint) */
@media (hover: none), (max-width: 760px) { .copy { opacity: 1; } .clip main pre:not(:has(> .language-text)) { padding-top: 38px; } }
/* what a command or program prints: framed, not filled, and nothing to copy */
pre:has(> .language-text) { background: none; border: 1px solid var(--line); }
.tok-k { color: var(--k); font-weight: 600; } .tok-s { color: var(--s); } .tok-c { color: var(--c); } .tok-n { color: var(--n); }
.tok-a { color: var(--a); } .tok-p { color: var(--p); } .tok-v { color: var(--v); } .tok-t { color: var(--t); }
table { border-collapse: collapse; display: block; overflow-x: auto; }
th, td { border: 1px solid var(--line); padding: 6px 12px; vertical-align: top; }
th { text-align: left; }
/* a table of options (label_cells): the description on a line of its own, across the table, under the option's other columns */
table.options, table.options :is(thead, tbody) { display: block; }
table.options tr { display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 4fr) minmax(0, 5fr) 64px 116px 36px; border-bottom: 1px solid var(--line); padding: 8px 0; }
table.options :is(th, td) { border: 0; padding: 0 12px 0 0; overflow-wrap: anywhere; }
table.options :is(th, td):last-child { grid-column: 1 / -1; padding: 4px 0 0; }
table.options td:first-child { font-weight: 600; }
.lock svg { width: 14px; height: 14px; fill: currentColor; vertical-align: -2px; }
/* a guide table of three columns or more where the text column is narrow (a phone, a window with the sidebar): a card per
   row, each cell under the last with its column's name, instead of a table that scrolls sideways */
@container (max-width: 720px) {
  table.cards, table.cards tbody, table.cards tr, table.cards td { display: block; }
  table.cards { overflow: visible; }
  table.cards thead { display: none; }
  table.cards tr { border: 1px solid var(--line); border-radius: 6px; margin: 0 0 12px; padding: 8px 12px; }
  table.cards td { border: 0; padding: 2px 0; overflow-wrap: anywhere; }
  table.cards td:empty { display: none; }
  table.cards td[data-label]::before { content: attr(data-label) " "; color: var(--muted); }
  table.cards td:first-child { font-weight: 600; }
  table.cards td:first-child::before { content: none; }
  table.cards td .lock .sr { position: static; width: auto; height: auto; clip: auto; margin-left: 4px; }
}
th button.sort { font: inherit; font-weight: 600; color: inherit; background: none; border: 0; padding: 0; cursor: pointer; text-align: inherit; }
th button.sort::after { content: ""; display: inline-block; width: 8px; height: 12px; margin-left: 6px; vertical-align: -1px; background: var(--muted);
  clip-path: polygon(50% 0, 100% 42%, 0 42%, 0 58%, 100% 58%, 50% 100%, 0 58%, 0 42%); }   /* up and down: the order a click gives */
th[aria-sort=ascending] button.sort::after { background: currentColor; clip-path: polygon(50% 0, 100% 42%, 0 42%); }
th[aria-sort=descending] button.sort::after { background: currentColor; clip-path: polygon(0 58%, 100% 58%, 50% 100%); }
p.filter input { font: inherit; font-size: 14px; padding: 2px 8px; color: var(--fg); background: var(--bg);
  border: 1px solid var(--line); border-radius: 6px; max-width: 100%; }
blockquote { margin: 0; padding: 0 16px; color: var(--muted); border-left: 4px solid var(--line); }
li.task { list-style: none; }
h1, h2, h3 { line-height: 1.25; }
h1 { font-size: 32px; letter-spacing: -.01em; } h2 { font-size: 22px; margin: 44px 0 12px; } h3 { font-size: 18px; margin: 32px 0 8px; }
.anchor { margin-left: 6px; color: var(--muted); text-decoration: none; opacity: 0; }
h2:hover .anchor, h3:hover .anchor, h4:hover .anchor, .anchor:focus { opacity: 1; }
nav.pager { display: flex; gap: 16px; margin-top: 48px; padding-top: 16px; border-top: 1px solid var(--line); }
nav.pager a { flex: 1 1 0; text-decoration: none; overflow-wrap: anywhere; }
nav.pager a span { display: block; font-size: 12px; color: var(--muted); }
nav.pager a[rel=next] { text-align: right; margin-left: auto; }
.snapshot { background: #fff8c5; color: #3b2300; border-bottom: 1px solid #d4a72c; padding: 8px max(24px, calc((100% - 1440px) / 2 + 24px)); }
@media (prefers-color-scheme: dark) { .snapshot { background: #3b2e00; color: #f0d58c; border-color: #9e6a03; } .snapshot a { color: #79c0ff; } }
@media (max-width: 1100px) { aside.toc { display: none; } }
@media (max-width: 760px) { .layout { display: block; }
  nav.pages { position: static; max-height: none; padding-bottom: 16px; border-right: 0; border-bottom: 1px solid var(--line); }
  nav.pages summary { display: list-item; cursor: pointer; font-weight: 600; }
  header, .snapshot { padding-left: 16px; padding-right: 16px; } main { padding: 16px; } h1, main.landing h1 { font-size: 26px; }
  main.landing { padding: 0 16px 48px; } main.landing > section, main.landing > section:first-child { display: block; padding: 24px 0; }
  main.landing h2 { font-size: 20px; margin-bottom: 12px; }
  :lang(en) main.landing pre { white-space: pre-wrap; overflow-wrap: anywhere; }   /* the version is in the first line: in view */
  main.landing :is(table, tbody, tr, tbody th, td) { display: block; } main.landing thead { display: none; }
  main.landing tr { padding: 10px 0; border-bottom: 1px solid var(--line); } main.landing tr:last-child { border: 0; padding-bottom: 0; }
  main.landing tbody :is(th, td) { border: 0; padding: 0; }
  dl.links { display: block; } dl.links dd { margin-bottom: 12px; } dl.links dd:last-child { margin-bottom: 0; }
  .search { margin-left: 0; width: 100%; } .search input { width: 100%; }
  .js:not(.ready) nav.pages details > :not(summary) { display: none; } }   /* as the script leaves it: nothing jumps */
.js .search[hidden] { display: block !important; visibility: hidden; }   /* its place, until the script shows it */
details.versions .missing { color: var(--muted); font-size: 12px; }
"""

# In the head, before the first paint: that there is a script, and a clipboard for the copy buttons, so the style keeps
# their places free and the page does not jump when SCRIPT, at its end, fills them.
HEAD_SCRIPT = 'document.documentElement.className = "js" + (navigator.clipboard ? " clip" : "");'

# The page's own script: an enhancement only (every page reads and navigates without it). Copy buttons on code blocks,
# "#" links on headings that have none, the sidebar collapsed on a phone, the version menu closed by a click elsewhere or
# Escape, and the search box (the version's search-index.js, loaded from the same site on first use). It must not contain
# a closing script tag or an HTML comment.
SCRIPT = r"""
(function () {
  "use strict";
  var d = document, b = d.body, each = function (s, f) { Array.prototype.forEach.call(d.querySelectorAll(s), f); };
  var say = function (k, f) { return b.getAttribute("data-" + k) || f; };
  // a split page's overview: a link to a section that moved goes on to its part (the overview keeps the id, so
  // without the script the reader lands on that part's entry)
  var moved = d.querySelector("ul.parts[data-anchors]");
  if (moved && location.hash.length > 1) {
    try {   // a malformed hash (%E0%A4) throws here, not in the rest of the script; only the map's own keys count
      var hash = decodeURIComponent(location.hash.slice(1)), map = JSON.parse(moved.getAttribute("data-anchors"));
      if (Object.prototype.hasOwnProperty.call(map, hash) && typeof map[hash] === "string") location.replace(map[hash] + "#" + encodeURIComponent(hash));
    } catch (e) {}
  }
  if (navigator.clipboard) each("main pre", function (pre) {
    if (pre.querySelector(".language-text")) return;   // what a command prints
    var wrap = d.createElement("div"), btn = d.createElement("button");
    wrap.className = "codeblock"; pre.parentNode.insertBefore(wrap, pre); wrap.appendChild(pre);
    btn.type = "button"; btn.className = "copy"; btn.setAttribute("aria-live", "polite"); btn.textContent = say("copy", "Copy");
    btn.addEventListener("click", function () {
      navigator.clipboard.writeText((pre.querySelector("code") || pre).textContent.replace(/\n$/, "")).then(function () {
        btn.textContent = say("copied", "Copied");
        setTimeout(function () { btn.textContent = say("copy", "Copy"); }, 1500);
      });
    });
    wrap.appendChild(btn);
    if (pre.scrollWidth <= pre.clientWidth) wrap.classList.add("fits");   // no long line it could cover
  });
  each("main h2[id], main h3[id]", function (h) {
    if (h.querySelector(".anchor")) return;
    var a = d.createElement("a");
    a.className = "anchor"; a.href = "#" + h.id; a.setAttribute("aria-label", say("anchor", "Link to this section")); a.textContent = "#";
    h.appendChild(d.createTextNode(" ")); h.appendChild(a);
  });
  var side = d.querySelector("details.sidebar");
  if (side && window.matchMedia) {
    // closed on a phone; opened again when the window grows past it (its summary is hidden there)
    var narrow = window.matchMedia("(max-width: 760px)");
    side.open = !narrow.matches;
    var follow = function (e) { side.open = !e.matches; };
    if (narrow.addEventListener) narrow.addEventListener("change", follow); else if (narrow.addListener) narrow.addListener(follow);
  }
  d.documentElement.classList.add("ready");
  // the sidebar scrolls by itself: the current page's entry into view, when it is below or above what is visible
  var nav = d.querySelector("nav.pages"), here = nav && nav.querySelector("[aria-current]");
  if (here && nav.scrollHeight > nav.clientHeight) {
    var at = here.getBoundingClientRect(), top = nav.getBoundingClientRect().top;
    if (at.top < top || at.bottom > window.innerHeight) nav.scrollTop += at.top - top - window.innerHeight / 3;
  }
  d.addEventListener("click", function (e) {
    each("details.versions[open]", function (v) { if (!v.contains(e.target)) v.open = false; });
  });
  d.addEventListener("keydown", function (e) {
    if (e.key === "Escape") each("details.versions[open]", function (v) { v.open = false; v.querySelector("summary").focus(); });
  });
  // tables of class "sortable": a button in each column head sorts by that column (a cell's data-sort, else its text;
  // numbers as numbers), again for the other direction; aria-sort tells which. An input[data-filter=X] keeps the rows of
  // the tables[data-filtered=X] whose text holds what was typed.
  each("table.sortable", function (t) {
    var heads = t.tHead ? t.tHead.rows[t.tHead.rows.length - 1].cells : [];
    Array.prototype.forEach.call(heads, function (th, col) {
      var btn = d.createElement("button");
      btn.type = "button"; btn.className = "sort";
      while (th.firstChild) btn.appendChild(th.firstChild);
      th.appendChild(btn);
      btn.addEventListener("click", function () {
        var up = th.getAttribute("aria-sort") !== "ascending";
        Array.prototype.forEach.call(heads, function (h) { h.removeAttribute("aria-sort"); });
        th.setAttribute("aria-sort", up ? "ascending" : "descending");
        var key = function (row) {
          var c = row.cells[col]; if (!c) return "";
          var v = c.hasAttribute("data-sort") ? c.getAttribute("data-sort") : c.textContent.trim();
          var n = parseFloat(v.replace(/[, ]/g, ""));
          return isNaN(n) || !/^[-+]?[\d.,\s]+(?:\/\d+)?%?$/.test(v) ? v.toLowerCase() : n;
        };
        Array.prototype.forEach.call(t.tBodies, function (tb) {
          var rows = Array.prototype.slice.call(tb.rows);
          rows.sort(function (a, b) {
            var x = key(a), y = key(b);
            if (typeof x !== typeof y) { x = String(x); y = String(y); }
            return (x < y ? -1 : x > y ? 1 : 0) * (up ? 1 : -1);
          });
          rows.forEach(function (r) { tb.appendChild(r); });
        });
      });
    });
  });
  // "Expand all" / "Collapse all" (p.expand, hidden without the script): every <details> of the table after them
  each("p.expand", function (p) {
    p.hidden = false;
    each("p.expand button[data-details]", function (btn) {
      btn.addEventListener("click", function () {
        var open = btn.getAttribute("data-details") === "open";
        each("main table details", function (x) { x.open = open; });
      });
    });
  });
  each("input[data-filter]", function (inp) {
    var name = inp.getAttribute("data-filter");
    inp.addEventListener("input", function () {
      var q = inp.value.toLowerCase().trim();
      each('table[data-filtered="' + name + '"] tbody tr', function (r) {
        r.hidden = q !== "" && r.textContent.toLowerCase().indexOf(q) < 0;
      });
    });
  });
  var box = d.getElementById("ksl-search");
  if (!box) return;
  var input = d.getElementById("ksl-q"), out = d.getElementById("ksl-results"), root = box.getAttribute("data-root");
  var index = null, loading = false;
  box.hidden = false;
  function show(on) { out.hidden = !on; input.setAttribute("aria-expanded", on ? "true" : "false"); }
  function message(text) {
    var p = d.createElement("p"); p.textContent = text; out.textContent = ""; out.appendChild(p); show(true);
  }
  function load() {
    if (index || loading) return;
    loading = true;
    var s = d.createElement("script");
    s.src = box.getAttribute("data-index");
    s.onload = function () { index = window.kslSearchIndex || []; run(); };
    s.onerror = function () {   // not "No results": nothing was searched; the next key tries again
      loading = false; s.remove();
      if (input.value.trim()) message(say("searchfailed", "The search did not load."));
    };
    d.head.appendChild(s);
  }
  function score(terms, strong, weak, extra) {
    var s = 0;
    for (var i = 0; i < terms.length; i++) {
      var w = terms[i];
      if (strong.indexOf(w) >= 0) s += 10; else if (extra && extra(w)) s += 3; else if (weak.indexOf(w) >= 0) s += 1; else return 0;
    }
    return s;
  }
  function run() {
    var terms = input.value.toLowerCase().split(/\s+/).filter(Boolean), hits = [];
    out.textContent = "";
    if (!terms.length) return show(false);
    index.forEach(function (p) {
      var t = p.t.toLowerCase(), hs = p.h.map(function (h) { return h[1].toLowerCase(); });
      // the inline code of each section (exception names, messages, options): found in its section, weakly
      var k = p.k || {}, code = function (id) { return (k[id] || "").toLowerCase(); };
      var all = Object.keys(k).map(code).join(" ");
      // p.a: the line of nav.toml that says what the page is about ("What changed in each release.")
      var about = (p.a || "").toLowerCase();
      var s = score(terms, t, (p.x || "").toLowerCase() + " " + all,
        function (w) { return about.indexOf(w) >= 0 || hs.some(function (h) { return h.indexOf(w) >= 0; }); });
      var sections = 0, every = function (x) { return terms.every(function (w) { return x.indexOf(w) >= 0; }); };
      p.h.forEach(function (h, j) {
        var hsc = score(terms, hs[j], t, function (w) { return code(h[0]).indexOf(w) >= 0; });
        if (hsc > terms.length) { hits.push({ s: hsc, u: p.u + "#" + h[0], t: p.t, sub: h[1] }); sections++; }
      });
      // the page itself when its title has every term, before any section ("android": the Android page), or when no
      // section matched (a section hit leads into the page already)
      if (s && (!sections || every(t))) hits.push({ s: s + (every(t) ? 10.5 : 0.5), u: p.u, t: p.t, sub: "" });
    });
    hits.sort(function (a, c) { return c.s - a.s || (a.t + a.sub < c.t + c.sub ? -1 : a.t + a.sub > c.t + c.sub ? 1 : 0); });
    if (!hits.length) return message(say("noresults", "No results"));
    var ul = d.createElement("ul");
    hits.slice(0, 12).forEach(function (h) {
      var li = d.createElement("li"), a = d.createElement("a"), st = d.createElement("strong");
      a.href = root + h.u; st.textContent = h.t; a.appendChild(st);
      if (h.sub) { var sub = d.createElement("span"); sub.className = "sub"; sub.textContent = h.sub; a.appendChild(sub); }
      li.appendChild(a); ul.appendChild(li);
    });
    out.appendChild(ul); show(true);
  }
  input.addEventListener("focus", load);
  input.addEventListener("input", function () { if (index) run(); else load(); });
  input.addEventListener("keydown", function (e) {
    var first = out.hidden ? null : out.querySelector("a");
    if (e.key === "ArrowDown" && first) { e.preventDefault(); first.focus(); }
    else if (e.key === "Enter" && first) { e.preventDefault(); location.href = first.href; }
    else if (e.key === "Escape") { input.value = ""; show(false); }
  });
  out.addEventListener("keydown", function (e) {
    var links = Array.prototype.slice.call(out.querySelectorAll("a")), i = links.indexOf(d.activeElement);
    if (e.key === "ArrowDown" && i < links.length - 1) { e.preventDefault(); links[i + 1].focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); (i > 0 ? links[i - 1] : input).focus(); }
    else if (e.key === "Escape") { show(false); input.focus(); }
  });
  d.addEventListener("click", function (e) { if (!box.contains(e.target)) show(false); });
  d.addEventListener("keydown", function (e) {
    var t = e.target.tagName;
    if (e.key === "/" && t !== "INPUT" && t !== "TEXTAREA" && !e.target.isContentEditable) { e.preventDefault(); input.focus(); }
  });
})();
"""


def kind_of(name):
    """final, prerelease, snapshot (a -SNAPSHOT build, never on Maven Central) or dev (the snapshot of main's tip)."""
    if name == DEV:
        return "dev"
    pre = _release_version().suffix(name)
    if pre is None:
        return "final"
    return "snapshot" if pre == "SNAPSHOT" else "prerelease"


# ------------------------------------------------------------------------------------------------- the version to install
HERE = os.path.dirname(os.path.abspath(__file__))
PUBLISHED_FILE = os.path.join(HERE, "published-version")   # the one place that holds it; its header says who changes it
CORRECTIONS_FILE = os.path.join(HERE, "corrections.json")
_V = r"[0-9][\w.-]*"   # whatever stands where a version does: a misspelt one is replaced, and refused, too
COORDINATE = re.compile(rf"(io\.kuicksilver:kuicksilver-[a-z0-9-]+:)({_V})")
# the Swift package's requirement in Package.swift, highlighted (a string is a span) or not
_STR = rf'(<span class="tok-s">)?"({_V})"((?:</span>)?)'
SWIFT = re.compile(rf'(kuicksilver-swift"(?:</span>)?, )(?:\.upToNextMinor\(from: {_STR}\)|exact: {_STR})')
DOWNLOAD = re.compile(rf"(/releases/download/v)({_V})(?=/)")
PRE = re.compile(r"<pre\b.*?</pre>", re.S)


def published():
    """The version of tools/docs/published-version: a release (never a -SNAPSHOT), on Maven Central."""
    try:
        with open(PUBLISHED_FILE, encoding="utf-8") as f:
            lines = [x.strip() for x in f if x.strip() and not x.startswith("#")]
    except OSError as e:
        sys.exit(f"site.py: {PUBLISHED_FILE}: {e.strerror}")
    if len(lines) != 1 or not _release_version().RELEASE.match(lines[0]):
        sys.exit(f"site.py: {PUBLISHED_FILE}: one line with a released version (X.Y.Z or a prerelease of it), not {lines}")
    return lines[0]


def install_version(name, entries=()):
    """The version the install snippets of the directory `name` give: a release's pages name that release (they are built
    once it is published); the pages of dev or a -SNAPSHOT name the published version, or a newer final release that has
    its pages in the site."""
    if kind_of(name) in ("final", "prerelease"):
        return name
    finals = [e["dir"] for e in entries if e["kind"] == "final"]
    return max([published(), *finals], key=version_key)


def write_versions(text, version, block=PRE):
    """text with `version` in the install lines of its code blocks (block: how one looks) and in every address of a
    release's download. A -SNAPSHOT stays: it is what a build from source publishes to mavenLocal()."""
    def coordinate(m):
        return m.group(0) if m.group(2).endswith("-SNAPSHOT") else m.group(1) + version

    def swift(m):   # SwiftPM takes no prerelease for a version range
        q = f'<span class="tok-s">"{version}"</span>' if m.group(2) or m.group(5) else f'"{version}"'
        return m.group(1) + (f"exact: {q}" if kind_of(version) == "prerelease" else f".upToNextMinor(from: {q})")
    text = block.sub(lambda b: SWIFT.sub(swift, COORDINATE.sub(coordinate, b.group(0))), text)
    return DOWNLOAD.sub(lambda m: m.group(1) + version, text)


def version_problems(text, name, version, block=None):
    """What a page of the directory `name` says about versions that is not so: an install line with another version than
    `version`, or its own release called not published. block: how a code block looks, when text is Markdown."""
    found = []
    for b in [m.group(0) for m in (block or PRE).finditer(text)]:
        found += [f"installs {m.group(0)}, not {version}" for m in COORDINATE.finditer(b)
                  if m.group(2) != version and not (m.group(2).endswith("-SNAPSHOT") and "mavenLocal" in text)]
        found += [f"installs the Swift package {m.group(3) or m.group(6)}, not {version}" for m in SWIFT.finditer(b)
                  if (m.group(3) or m.group(6)) != version]
    found += [f"names the download of {m.group(2)}, not of {version}" for m in DOWNLOAD.finditer(text) if m.group(2) != version]
    if kind_of(name) in ("final", "prerelease"):
        plain = re.sub(r"<[^>]+>", "", re.sub(r"<(script|style)\b.*?</\1>", "", text, flags=re.S))
        plain = re.sub(r"\s+", " ", re.sub(r"[*`]|^> ?", "", plain, flags=re.M))   # Markdown's marks
        own = rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\d)"
        if re.search(rf"{own},? (?:will be (?:published )?on Maven|is not (?:yet )?(?:on Maven|published)"
                     rf"|(?:is )?(?:still )?(?:the release )?in preparation)|\buntil {own} is (?:out|published|on Maven)", plain, re.I):
            found.append(f"says that {name} is not published")
    return found


def corrections():
    """tools/docs/corrections.json: [{version, page, find, replace, why}], texts of published pages that became untrue
    after their tag, which never changes. `index` puts `replace` for `find` (HTML as the page has it; page may be a
    pattern, guide/changelog*.html)."""
    try:
        with open(CORRECTIONS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        assert all(set(c) == {"version", "page", "find", "replace", "why"} and all(isinstance(v, str) and v for v in c.values())
                   and c["find"] not in c["replace"] for c in data)
    except (OSError, ValueError, TypeError, AssertionError) as e:
        sys.exit(f"site.py: {CORRECTIONS_FILE}: not a list of version, page, find, replace and why ({e})")
    return data


def slug(heading):
    """GitHub's heading anchor (the same rule as tools/check/links.sh): lower case, markup and punctuation dropped."""
    h = re.sub(r"`([^`]*)`", r"\1", heading)
    h = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", h)
    h = re.sub(r"<[^>]+>", "", h).strip().lower()
    out = []
    for ch in h:
        cat = unicodedata.category(ch)
        if ch in "-_ " or cat[0] in "LN" or cat == "Mn":
            out.append("-" if ch == " " else ch)
    return "".join(out)


# ------------------------------------------------------------------------------------------------- syntax highlighting
# Build-time highlighting of the guide's code blocks: one regular expression per language, whose named groups are the
# token classes (k keyword, s string, c comment, n number, a annotation or option, p key, v variable, t tag or section).
# A language without one is shown as plain text.

def _words(ws):
    return r"(?<![\w$])(?:" + "|".join(ws.split()) + r")(?![\w$])"


_KOTLIN = ("package import class interface object fun val var if else when for while do return break continue throw try "
           "catch finally in is as this super null true false typealias constructor companion sealed enum annotation open "
           "abstract override private protected public internal inline suspend lateinit const vararg reified crossinline "
           "noinline operator infix external tailrec expect actual")
_SWIFT = ("import func let var if else guard for in while repeat return break continue throw throws try catch do struct "
          "class enum protocol extension self nil true false init deinit public private internal static async await")
HIGHLIGHT = {
    "kotlin": re.compile(
        r"(?P<c>//[^\n]*|/\*.*?\*/)|(?P<s>\"\"\"[\s\S]*?\"\"\"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\(?:u[0-9a-fA-F]{4}|.)|[^'\\\n])')"
        r"|(?P<a>@[A-Za-z_][\w.]*(?::[A-Za-z_]\w*)?)"
        r"|(?P<n>(?<![\w.])(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?)[fFLuU]*(?!\w))"
        rf"|(?P<k>{_words(_KOTLIN)})", re.S),
    "swift": re.compile(
        r"(?P<c>//[^\n]*|/\*.*?\*/)|(?P<s>\"\"\"[\s\S]*?\"\"\"|\"(?:\\.|[^\"\\\n])*\")|(?P<a>@[A-Za-z_]\w*)"
        r"|(?P<n>(?<![\w.])\d[\d_]*(?:\.\d[\d_]*)?(?!\w))" rf"|(?P<k>{_words(_SWIFT)})", re.S),
    "sh": re.compile(
        r"(?P<c>(?<!\S)#[^\n]*)|(?P<s>'[^']*'|\"(?:\\.|[^\"\\])*\")"
        r"|(?P<v>\$\{[^}\n]*\}|\$[A-Za-z_]\w*|\$[0-9#?@*$!-])"
        r"|(?P<k>(?<![\w$./-])(?:if|then|else|elif|fi|for|in|do|done|while|until|case|esac|function|return|export|local|"
        r"unset|readonly|exit|source)(?![\w./-]))"
        r"|(?P<a>(?<![\w$./-])--?[A-Za-z][\w-]*)"),
    "conf": re.compile(
        r"(?P<c>(?<!\S)(?:#|//)[^\n]*)|(?P<t>^[ \t]*\[\[?[^\]\n]+\]\]?)"
        r"|(?P<s>\"\"\"[\s\S]*?\"\"\"|\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*')"
        r"|(?P<p>^[ \t]*[A-Za-z0-9_.\-]+(?=[ \t]*[=:{]))"
        r"|(?P<k>(?<![\w.-])(?:true|false|null|on|off)(?![\w.-]))"
        r"|(?P<n>(?<![\w.-])-?\d[\d_]*(?:\.\d+)?(?:ms|s|m|h|d)?(?![\w.-]))", re.M),
    "json": re.compile(
        r"(?P<p>\"(?:\\.|[^\"\\\n])*\"(?=\s*:))|(?P<s>\"(?:\\.|[^\"\\\n])*\")|(?P<n>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
        r"|(?P<k>\b(?:true|false|null)\b)"),
    "yaml": re.compile(
        r"(?P<c>(?<!\S)#[^\n]*)|(?P<p>^[ \t]*(?:- )?[\w.\-/]+(?=:(?:[ \t]|$)))"
        r"|(?P<s>\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*')"
        r"|(?P<k>(?<![\w.-])(?:true|false|null|yes|no|on|off)(?![\w.-]))"
        r"|(?P<n>(?<![\w.-])-?\d+(?:\.\d+)?(?![\w.-]))", re.M),
    "xml": re.compile(
        r"(?P<c><!--[\s\S]*?-->)|(?P<t></?[\w:.-]+|/?>)|(?P<a>(?<=\s)[\w:.-]+(?==))|(?P<s>\"[^\"\n]*\"|'[^'\n]*')"),
    "dockerfile": re.compile(
        r"(?P<c>^[ \t]*#[^\n]*)|(?P<k>^[ \t]*(?:FROM|RUN|COPY|ADD|ENV|ARG|WORKDIR|ENTRYPOINT|CMD|EXPOSE|USER|LABEL|VOLUME|"
        r"HEALTHCHECK|SHELL|STOPSIGNAL|ONBUILD)(?![\w-])|(?<=\s)AS(?=\s))|(?P<s>\"(?:\\.|[^\"\\\n])*\")"
        r"|(?P<v>\$\{[^}\n]*\}|\$[A-Za-z_]\w*)", re.M),
}
LANGUAGE = {"kotlin": "kotlin", "kt": "kotlin", "kts": "kotlin", "java": "kotlin", "swift": "swift",
            "sh": "sh", "shell": "sh", "bash": "sh", "zsh": "sh", "console": "sh",
            "toml": "conf", "conf": "conf", "hocon": "conf", "properties": "conf", "ini": "conf", "proguard": "conf",
            "pro": "conf", "json": "json", "yaml": "yaml", "yml": "yaml", "xml": "xml", "html": "xml",
            "dockerfile": "dockerfile", "docker": "dockerfile"}


def highlight(code, lang, _attrs=""):
    """The code as HTML with <span class="tok-X"> tokens, or "" (markdown-it then escapes it as plain text)."""
    rx = HIGHLIGHT.get(LANGUAGE.get((lang or "").lower(), ""))
    if not rx or not code:
        return ""
    out, pos = [], 0
    for m in rx.finditer(code):
        if m.end() == m.start():
            continue
        out.append(html.escape(code[pos:m.start()], quote=False))
        out.append(f'<span class="tok-{m.lastgroup}">{html.escape(m.group(0), quote=False)}</span>')
        pos = m.end()
    out.append(html.escape(code[pos:], quote=False))
    return "".join(out)


# ------------------------------------------------------------------------------------------------------------- pages
# a development snapshot's pages stay out of search results, where they would compete with the release pages
NOINDEX = '<meta name="robots" content="noindex">\n'


API_BAR = re.compile(r'<nav class="ksl-site[" ].*?</nav>', re.S)   # what an older generator wrote
API_GUIDE = re.compile(r'(<code class="lang-kotlin">docs/guide/([a-z0-9-]+)\.md</code>)(?!</a>)')
VERSIONS_JS = "versions.js"
API_HEAD = '<div class="ksl-head">'   # in every API page: the page has the site's header
# in the head of every API page: the site's header (its look in STYLE, here with the colours of Dokka's own switch,
# html.theme-dark), the snapshot banner, and what the header makes redundant in Dokka's bar: the name and the version.
# Dokka's page is a column as high as the window (.root); under the header it takes the rest.
API_STYLE = """<style class="ksl-api">
:root { --ksl-bg: #ffffff; --ksl-fg: #1b1f23; --ksl-muted: #59626b; --ksl-line: #d6dbe0; --ksl-link: #005c87;
  --color-background-nav: #353c43; --color-background-nav-dt: #1d2226; --color-key-blue: #0b6e9e; --color-key-blue-hover: #005c87; }
.theme-dark { --ksl-bg: #14171a; --ksl-fg: #e3e7ea; --ksl-muted: #9aa4ad; --ksl-line: #353c43; --ksl-link: #72bfe4; }
body { display: flex; flex-direction: column; } body > .root { flex: 1 1 auto; height: auto; min-height: 0; }
body > .ksl-head, body > .snapshot { flex: none; }
.ksl-head { background: var(--ksl-bg); color: var(--ksl-fg); border-bottom: 1px solid var(--ksl-line); padding: 10px 24px;
  font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif; }
.ksl-head header, .ksl-head nav { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 16px; } 
.ksl-head header { gap: 8px 20px; padding: 0; margin: 0; width: auto; position: static; } .ksl-head nav { flex: 1 1 auto; }
.ksl-head a { color: var(--ksl-fg); text-decoration: none; } .ksl-head a:hover { color: var(--ksl-link); text-decoration: underline; }
.ksl-head .name { font-weight: 600; font-size: 18px; }
.ksl-head a[aria-current] { font-weight: 600; text-decoration: underline; text-decoration-thickness: 2px; text-underline-offset: 6px; }
.ksl-head .version, .ksl-head select { color: var(--ksl-muted); font: inherit; font-size: 14px; }
.ksl-head select { background: var(--ksl-bg); border: 1px solid var(--ksl-line); border-radius: 4px; padding: 2px 4px; }
.ksl-head :focus-visible { outline: 2px solid var(--ksl-link); outline-offset: 2px; }
.navigation .library-name--link, .navigation #library-version, .navigation .navigation-controls--break { display: none; }
.snapshot { background: #fff8c5; color: #3b2300; padding: 8px 24px; font: 14px/1.5 sans-serif; border-bottom: 1px solid #d4a72c; }
.snapshot a { color: #0969da; } .snapshot code { color: inherit; background: none; }
.theme-dark .snapshot { background: #3b2e00; color: #f0d58c; border-color: #9e6a03; } .theme-dark .snapshot a { color: #79c0ff; }
@media (max-width: 760px) { .ksl-head { padding: 10px 16px; } .ksl-head nav { flex-basis: 100%; } .snapshot { padding: 8px 16px; }
  .navigation .navigation-controls { background: none; } .navigation .navigation-controls--btn_toc { margin-left: 0; } }
</style>"""


def api_page(text, vroot, version, page, guides):
    """An API (Dokka) page under the site's header, with a menu of the versions (filled by VERSIONS_JS at the site's root,
    one small file, so a new release does not rewrite thousands of API pages), above Dokka's own bar, which keeps its
    theme, target and search buttons; and its "docs/guide/<page>.md" linked to the page. vroot: the relative path from
    the page to the version directory; page: its path under api/; guides: the names of the version's guide pages. A page
    that has the header is left as it is; what an older generator added is replaced; a file that is no page (Dokka's
    navigation) stays."""
    if API_HEAD in text or not re.search(r"<body[^>]*>", text):
        return text
    esc = html.escape
    text = re.sub(r'<style class="ksl-api">.*?</style>\n?', "", API_BAR.sub("", text), flags=re.S)
    text = re.sub(r'(<div class="snapshot" role="note") style="[^"]*"', r"\1", text, count=1)
    switcher = (f'<span class="version"><span>{esc(version)}</span><script defer src="{vroot}../{VERSIONS_JS}" '
                f'data-root="{vroot}../" data-version="{esc(version)}" data-page="api/{esc(page)}"></script></span>')
    head = header(f"{vroot}../", vroot, "api", verify=False, start="quickstart" in guides, changelog=HISTORY in guides,
                  switcher=switcher, search=False).strip()
    text = re.sub(r"(<body[^>]*>)", lambda m: f"{m.group(1)}{API_HEAD}{head}</div>", text, count=1)
    if "</head>" in text:
        text = text.replace("</head>", API_STYLE + "\n</head>", 1)
    else:
        text = re.sub(r"(<body[^>]*>)", lambda m: m.group(1) + API_STYLE, text, count=1)
    return API_GUIDE.sub(lambda m: f'<a href="{vroot}guide/{m.group(2)}.html">{m.group(1)}</a>' if m.group(2) in guides
                         else m.group(1), text)


def versions_js(entries, verified=()):
    """The version menu of the API reference: the versions of the site's own menu (and the page's own), each to the same
    page where that version has it, else to its API reference's start. verified: the versions with verification pages,
    which can come after the API reference: the script adds the header's link to them."""
    listed = [e for _, group in menu_groups(entries) for e in group]
    data = [[e["dir"], ", ".join([LABELS["badge." + e["kind"]]] * (e["kind"] != "dev")
                                 + [LABELS["badge.latest"]] * e["latest"])] for e in listed]
    return ("""(function () {
  "use strict";
  var s = document.currentScript, root = s.getAttribute("data-root"), own = s.getAttribute("data-version");
  var page = s.getAttribute("data-page"), versions = """ + json.dumps(data) + """;
  var verified = """ + json.dumps(sorted(verified)) + """, site = document.querySelector(".ksl-head nav");
  if (site && verified.indexOf(own) >= 0) {
    var api = site.querySelector("[aria-current]"), v = document.createElement("a");
    v.href = api.getAttribute("href").replace(/api\\/index\\.html$/, "verify/index.html");
    v.textContent = """ + json.dumps(LABELS["nav.verify"]) + """;
    site.insertBefore(v, api.nextSibling);
  }
  if (!versions.some(function (v) { return v[0] === own; })) versions.unshift([own, ""]);
  var menu = document.createElement("select");
  menu.setAttribute("aria-label", "Version");
  versions.forEach(function (v) {
    var o = document.createElement("option");
    o.value = v[0]; o.textContent = v[0] + (v[1] ? " (" + v[1] + ")" : ""); o.selected = v[0] === own;
    menu.appendChild(o);
  });
  menu.addEventListener("change", function () {
    var to = root + menu.value + "/", go = function (p) { location.href = to + p; };
    fetch(to + page, { method: "HEAD" }).then(function (r) { go(r.ok ? page : "api/index.html"); },
                                              function () { go("api/index.html"); });
  });
  // back to this page from the browser's cache: the menu names its version again
  window.addEventListener("pageshow", function () { menu.value = own; });
  if (s.previousSibling && s.parentNode.className === "version") s.parentNode.removeChild(s.previousSibling);   // the plain number
  s.parentNode.insertBefore(menu, s);
})();
""")


def snapshot_banner(sha, date, landing="../../index.html"):
    """The notice on every page of a development snapshot (the guide, the API reference; the verification pages have
    their own, translated, from tools/docs/verify.py)."""
    if not sha:
        return ""
    # the short hash (a full one overflows a phone line), the full one in the title and on GitHub's commit page
    short = html.escape(sha[:12])
    code = (f'<a href="{REPO}/commit/{html.escape(sha)}" title="{html.escape(sha)}"><code>{short}</code></a>'
            if re.fullmatch(r"[0-9a-f]{40}", sha) else f'<code title="{html.escape(sha)}">{short}</code>')
    return (f'<div class="snapshot" role="note"><strong>Development snapshot</strong> of {code} '
            f"({html.escape(date)}), not a release."
            + (f' Releases: <a href="{landing}">all versions</a>.' if landing else "") + "</div>\n")


def header(root, vroot, section=None, label="", labels=LABELS, verify="region", switcher=None, start="region",
           changelog="region", extra="", search=True):
    """The header of every generated page. root: the relative path from the page to the site root; vroot: to the version
    directory its Guide, API reference and How we verify links name. label: the version shown until `index` writes the
    version switcher (switcher: the switcher itself, for the landing page). verify, start (its Quickstart), changelog:
    "region" (the link is written by `index` when the version has the pages), True, False, or for start its address. search: whether the version has a search index."""
    esc = html.escape

    def cur(s):
        return ' aria-current="true"' if s == section else ""

    verify_link = f'<a href="{vroot}verify/index.html"{cur("verify")}>{esc(labels["nav.verify"])}</a>'
    if verify == "region":
        verify_link = "<!--ksl:verify--><!--/ksl:verify-->"
    elif not verify:
        verify_link = ""
    start_link = f'<a href="{start if isinstance(start, str) else vroot + QUICKSTART}"{cur("start")}>{esc(labels["nav.start"])}</a>'
    if start == "region":
        start_link = "<!--ksl:start--><!--/ksl:start-->"
    elif not start:
        start_link = ""
    changes_link = f'<a href="{vroot}{CHANGELOG}"{cur("changelog")}>{esc(labels["nav.changelog"])}</a>'
    if changelog == "region":
        changes_link = "<!--ksl:changelog--><!--/ksl:changelog-->"
    elif not changelog:
        changes_link = ""
    if switcher is None:
        switcher = f'<!--ksl:versions--><span class="version">{esc(label)}</span><!--/ksl:versions-->'
    return (
        f'<header><a class="name" href="{root}index.html">Kuicksilver</a>{switcher}'
        f'<nav class="site" aria-label="Site">{start_link}<a href="{vroot}guide/index.html"{cur("guide")}>{esc(labels["nav.guide"])}</a>'
        f'<a href="{vroot}api/index.html"{cur("api")}>{esc(labels["nav.api"])}</a>{verify_link}{changes_link}<a href="{REPO}">GitHub</a></nav>'
        + (f'<div class="search" id="ksl-search" role="search" data-index="{vroot}{SEARCH_INDEX}" data-root="{vroot}" hidden>'
        f'<label class="sr" for="ksl-q">{esc(labels["nav.search"])}</label>'
        f'<input id="ksl-q" type="search" placeholder="{esc(labels["nav.search"])}" autocomplete="off" spellcheck="false" '
        f'role="combobox" aria-autocomplete="list" aria-controls="ksl-results" aria-expanded="false"><div id="ksl-results" class="results" hidden></div></div>'
           if search else "")
        + f"{extra}</header>\n"
    )


def document(title, header_html, body, *, lang="en", head="", style=None, banner="", nav="", toc="", labels=LABELS,
             main_class=""):
    """A whole page: the shared header, an optional sidebar (nav) and table of contents (toc), the page's script."""
    esc = html.escape
    cls = f' class="{main_class}"' if main_class else ""
    main = f'<main id="content"{cls}>\n{body}\n</main>'
    return (
        f'<!DOCTYPE html>\n<html lang="{lang}">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n{head}<script>{HEAD_SCRIPT}</script>\n<style>{STYLE if style is None else style}</style>\n</head>\n"
        f'<body data-copy="{esc(labels["ui.copy"])}" data-copied="{esc(labels["ui.copied"])}" '
        f'data-noresults="{esc(labels["ui.noresults"])}" data-searchfailed="{esc(labels["ui.searchfailed"])}" data-anchor="{esc(labels["ui.anchor"])}">\n'
        f'<a class="skip" href="#content">{esc(labels["nav.skip"])}</a>\n{header_html}{banner}'
        + (f'<div class="layout">{nav}{main}{toc}</div>' if nav or toc else main)
        + f"\n<script>{SCRIPT}</script>\n</body>\n</html>\n"
    )


def page(title, version, body, nav="", depth=2, banner="", toc="", section="guide", markdown=""):
    """A page of the guide (depth 2: <dir>/guide/<page>.html). markdown: the file with its Markdown copy."""
    up = "../" * depth
    return document(title, header(up, "../", section, version), body, head=(NOINDEX if banner else "")
                    + (f'<link rel="alternate" type="text/markdown" href="{markdown}">\n' if markdown else ""), banner=banner,
                    nav=nav, toc=toc)


# ------------------------------------------------------------------------------------------------------------- guide
def load_splits(src, names):
    """The [[split]] tables of DIR/nav.toml: {page: [(part, title, first heading id), ...]}, a long page shown on the site
    as an overview and parts (its Markdown stays one file: links into it, llms-full.txt and the KDoc keep naming it).
    Exits naming every problem but an anchor the page lacks (render_guide skips that part with a warning)."""
    import tomllib
    with open(os.path.join(src, NAV), "rb") as f:
        raw = tomllib.load(f).get("split", [])
    problems, out, taken = [], {}, set(names)
    if not isinstance(raw, list):
        sys.exit(f"site.py: {NAV}: split must be [[split]] tables")
    for i, t in enumerate(raw, 1):
        page, parts = (t.get("page"), t.get("parts")) if isinstance(t, dict) else (None, None)
        if not isinstance(t, dict) or set(t) - {"page", "parts"}:
            problems.append(f"split {i}: a table of page and parts only")
            continue
        if page not in names or page in out:
            problems.append(f"split {i}: {page!r} is no page of the guide, or split twice")
            continue
        if not isinstance(parts, list) or not parts:
            problems.append(f"split '{page}' has no parts")
            continue
        out[page] = []
        for j, part in enumerate(parts, 1):
            ok = isinstance(part, dict) and set(part) == {"name", "title", "from"} and all(
                isinstance(part[k], str) and part[k].strip() for k in part)
            if not ok or not re.fullmatch(r"[a-z0-9-]+", part["name"]) or part["name"] in taken:
                problems.append(f"split '{page}' part {j}: name (a new page name), title and from (a heading id) needed")
                continue
            taken.add(part["name"])
            out[page].append((part["name"], part["title"], part["from"]))
    if problems:
        sys.exit(f"site.py: {NAV}: " + "; ".join(problems))
    return out


def load_nav(src, names, borrowed=False):
    """The groups of DIR/nav.toml as [(title, [page, ...], [old anchor, ...])] and its {page: what it is about}; exits naming every problem: a page in no group or in two, a
    name that is no page, a group without a title or pages, an unknown key. borrowed: the file is a later commit's (a tag
    without one, built again by pages.yml), so a page written since the tag is left out, not a problem."""
    path = os.path.join(src, NAV)
    try:
        import tomllib
    except ImportError:
        sys.exit("site.py: reading the guide's nav.toml needs Python 3.11 or newer (tomllib)")
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError:
        sys.exit(f"site.py: no {NAV} in the guide directory: the sidebar groups, every page in exactly one")
    except tomllib.TOMLDecodeError as e:
        sys.exit(f"site.py: {NAV}: {e}")
    problems, seen, groups = [], {}, []
    if set(data) - {"group", "split", "about"}:
        problems.append(f"unknown keys {sorted(set(data) - {'group', 'split', 'about'})} (only [[group]], [[split]] and [about] tables)")
    about = data.get("about", {})
    if not isinstance(about, dict) or not all(isinstance(v, str) and v.strip() for v in about.values()):
        problems.append("about must be a table of a line of text per page")
        about = {}
    problems += [f"about '{p}': no such page in a group" for p in about
                 if not any(p in g.get("pages", []) for g in data.get("group", []) if isinstance(g, dict))]
    raw = data.get("group")
    if not isinstance(raw, list) or not raw:
        problems.append("no [[group]]")
        raw = []
    for i, g in enumerate(raw, 1):
        if not isinstance(g, dict):
            problems.append(f"group {i} is not a table")
            continue
        title, pages = g.get("title"), g.get("pages")
        was = g.get("was", [])
        if set(g) - {"title", "pages", "was"}:
            problems.append(f"group {i}: unknown keys {sorted(set(g) - {'title', 'pages', 'was'})}")
        if not isinstance(was, list) or not all(isinstance(a, str) and re.fullmatch(r"[a-z0-9-]+", a) for a in was):
            problems.append(f"group {i}: was is a list of old anchors")
            was = []
        if not isinstance(title, str) or not title.strip():
            problems.append(f"group {i} has no title")
            title = f"group {i}"
        if not isinstance(pages, list) or not pages or not all(isinstance(p, str) for p in pages):
            problems.append(f"group '{title}' has no list of pages")
            continue
        for p in pages:
            if p in seen:
                problems.append(f"'{p}' is in two groups ('{seen[p]}', '{title}')")
            elif p not in names and borrowed:
                print(f"site.py: {NAV}: '{p}' is not a page of this version's guide: left out", file=sys.stderr)
            elif p not in names:
                problems.append(f"'{p}' (group '{title}') is not a page of the guide ({p}.md)")
            seen.setdefault(p, title)
        groups.append((title, [p for p in pages if p in names], was))
    for n in names:
        if n not in seen:
            problems.append(f"{n}.md is in no group: add it to {NAV}")
    # the guide index has one h2 per group, its id the title's anchor: unique, and none of the page's own ids
    slugs = {}
    for title, sl in [(t, slug(t) or "section") for t, _, _ in groups] + [(t, a) for t, _, was in groups for a in was]:
        if sl in slugs:
            problems.append(f"groups '{slugs[sl]}' and '{title}' have the same anchor #{sl}")
        elif sl in FIXED_IDS or re.fullmatch(r"navgroup-\d+", sl):
            problems.append(f"group '{title}' would take the page's own id #{sl}")
        slugs.setdefault(sl, title)
    if problems:
        sys.exit(f"site.py: {NAV}:\n  " + "\n  ".join(problems))
    return groups, about


def inline_text(tok):
    """The plain text of an inline token: text and code, no markup, no raw HTML."""
    out = []
    for c in tok.children or []:
        if c.type in ("text", "code_inline"):
            out.append(c.content)
        elif c.type in ("softbreak", "hardbreak"):
            out.append(" ")
        elif c.type == "image":
            out.append(inline_text(c))
    return re.sub(r"\s+", " ", "".join(out)).strip()


HEADING = re.compile(r'<(h[2-4]) id="([^"]+)">(.*?)</\1>', re.S)


# guide pages made from documents outside docs/guide (the one source stays there): name -> (title, or None for the first
# piece's own, [(file, its "## " section, or None for the whole document)])
GENERATED = {
    "install": (None, [("docs/install.md", None)]),
    "modules": ("Which module", [("docs/install.md", "Modules")]),
    "samples": ("Samples", [("README.md", "See it work"), ("samples/README.md", "Where the library comes from"),
                            ("samples/README.md", "Versions and copying a sample out")]),
    "stability": (None, [("docs/stability.md", None)]),
    "platforms": (None, [("docs/stability.md", "Platforms")]),
    "changelog": (None, [("CHANGELOG.md", None)]),
}
GENERATED_START = {"samples/README.md": "samples"}   # a document whose address without an anchor leads to such a page
HISTORY = "changelog"   # the page whose text names old versions on purpose: no version in it is rewritten or checked
LLMS_FILES = ("llms.txt", "llms-small.txt", "llms-full.txt", "llms-spec.txt")   # for language-model readers (llmstxt.org)
SITE = "https://kuicksilver.github.io/kuicksilver/"
MAIN_LINK = re.compile(rf"{re.escape(REPO)}/(?:blob|tree)/main/([^\s)#]*)(#[^\s)]*)?")
GENERATED_ANCHORS = {}   # (name, file, section) -> the heading ids of that section (a link to one goes to the page)
MD_FENCE = re.compile(r"^(?: {0,3})(`{3,}|~{3,})[^\n]*\n.*?(?:^ {0,3}\1[`~]*[ \t]*$|\Z)", re.S | re.M)
MD_LINK = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
MD_CODE = re.compile(r"(`+)(?!`).+?(?<!`)\1(?!`)", re.S)


def outside_code(text, fn, spans=False):
    """fn applied to the Markdown between the fenced code blocks (spans: and between the code spans)."""
    def apply(part, code, inner):
        out, at = [], 0
        for m in code.finditer(part):
            out += [inner(part[at:m.start()]), m.group(0)]
            at = m.end()
        return "".join(out + [inner(part[at:])])
    return apply(text, MD_FENCE, (lambda part: apply(part, MD_CODE, fn)) if spans else fn)


def _nav_listed(src):
    """Every page name nav.toml lists (nothing when it does not read; load_nav reports that)."""
    try:
        import tomllib
        with open(os.path.join(src, NAV), "rb") as f:
            return {p for g in tomllib.load(f).get("group", []) if isinstance(g, dict) for p in g.get("pages", []) or []
                    if isinstance(p, str)}
    except (ImportError, OSError, ValueError):
        return set()


def _section(text, heading):
    """(start, end) of the text below "## heading" up to the next "## ", None without it."""
    text = MD_FENCE.sub(lambda f: re.sub(r"[^\n]", " ", f.group(0)), text)   # a "## " line of a code block is no heading
    m = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", text, re.S | re.M)
    return (m.start(), m.start(1), m.end()) if m else None


def generated_pages(src, names):
    """The generated guide pages whose name nav.toml lists (a tag whose nav.toml does not, has none): their documents'
    text as one page, its links made relative to docs/guide. A section that has a page of its own is a link to it in
    the page of the whole document. {name: Markdown}"""
    out = {}
    listed = _nav_listed(src)
    GENERATED_ANCHORS.clear()
    texts = {}
    for name, (title, pieces) in GENERATED.items():
        if name not in listed or name in names:
            continue
        for file, heading in pieces:
            if file not in texts:
                try:
                    with open(os.path.join(src, "..", "..", file), encoding="utf-8") as f:
                        # a comment is for the reader of the source (the licence, a note to a maintainer)
                        texts[file] = outside_code(f.read(), lambda s: re.sub(r"<!--.*?-->\n*", "", s, flags=re.S)).lstrip()
                except OSError:
                    texts[file] = None
        found = [(f, h, _section(texts[f], h) if h else (0, 0, len(texts[f]))) for f, h in pieces if texts[f]]
        found = [(f, h, at) for f, h, at in found if at]
        if found:
            out[name] = (title, found)
    own = {(f, h): n for n, (_, found) in out.items() for f, h, _ in found if h}
    for name, (title, found) in out.items():
        parts = [f"# {title}\n"] if title else []
        for k, (file, heading, (start, body_at, end)) in enumerate(found):
            body = texts[file][body_at:end]
            if heading:
                GENERATED_ANCHORS[name, file, heading] = {slug(heading)} | {slug(h) for h in re.findall(r"^#{3,6} (.+)$", body, re.M)}
                if k == 0:   # its subsections are the page's sections
                    body = re.sub(r"^(#{3,6}) ", lambda h: h.group(1)[1:] + " ", body, flags=re.M)
                    if not title:
                        parts.append(f"# {heading}\n")
                else:
                    parts.append(f"## {heading}\n")
            else:
                for (f, h), page_name in own.items():
                    at = _section(body, h) if f == file and page_name != name else None
                    if at:
                        body = f"{body[:at[1]]}\nThis has a page of its own: [{h}]({page_name}.md).\n\n{body[at[2]:]}"

            def relink(lm, file=file):
                url = lm.group(2)
                if SCHEME.match(url) or url == f"{own.get((file, None))}.md" or url[:-3] in out and url.endswith(".md"):
                    return lm.group(0)
                path, _, frag = url.partition("#")
                target = posixpath.normpath(posixpath.join(posixpath.dirname(file), path)) if path else file
                return lm.group(1) + posixpath.relpath(target, "docs/guide") + (f"#{frag}" if frag else "") + lm.group(3)
            parts.append(outside_code(body, lambda s: MD_LINK.sub(relink, s), spans=True).strip("\n") + "\n")
        text = "\n".join(parts)
        if name == "platforms":
            text = text.replace("\n", "\n\n<!--ksl:vlink:platforms--><!--/ksl:vlink-->\n", 1)
        out[name] = text
    return out


def generated_target(target, frag, names):
    """The generated guide page (of names) that shows the repository file `target`, or its section with the anchor
    `frag`, as "<name>.html#anchor"; None when no page does."""
    for (name, file, heading), ids in GENERATED_ANCHORS.items():
        if name in names and file == target and frag in ids:
            first = next(h for f, h in GENERATED[name][1] if h)
            return f"{name}.html" + ("" if frag == slug(heading) and heading == first else f"#{frag}")
    for name, (_, pieces) in GENERATED.items():
        if name in names and ((target, None) in pieces or not frag and GENERATED_START.get(target) == name):
            return f"{name}.html" + (f"#{frag}" if frag else "")
    return None


RFC_TEXT = re.compile(r"\bRFC[ \u00a0](\d+)\b(?:(?:,?[ \u00a0]+section|[ \u00a0]*§)[ \u00a0]*(\d+(?:\.\d+)*))?")
NO_LINK = {"a", "code", "pre", "h1", "h2", "h3", "h4", "h5", "h6", "script", "style"}


def rfc_blocks():
    """tools/docs/rfc_blocks.py, the generator of the RFC pages, as a module."""
    import importlib.util
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("ksl_rfc_blocks", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                                 "rfc_blocks.py"))
    rb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rb)
    return rb


def rfc_targets(path):
    """{RFC number: [(its clauses, row id), ...]} of the notes in rfc-compliance.json (the RFC pages), {} without it."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("schema") != rfc_blocks().SCHEMA:   # render_rfc makes no pages of it
            return {}
        return {n["rfc"].removeprefix("RFC "): [(re.findall(r"§\s*(\d+(?:\.\d+)*)", r.get("clause", "")), r["id"])
                                               for r in n.get("requirements", [])] for n in data["notes"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def link_rfcs(body, targets, prefix="../rfc/"):
    """body with every "RFC NNNN" of its text (not in a link, code or heading) linked to that RFC's page, when it has
    one, and "RFC NNNN section X.Y" or "§X.Y" to the first requirement of that section or one inside it."""
    if not targets:
        return body
    out, stack = [], []
    for part in re.split(r"(<[^>]+>)", body):
        if part.startswith("<"):
            m = re.match(r"<(/?)([a-zA-Z0-9]+)", part)
            if m and m.group(2).lower() in NO_LINK and not part.endswith("/>"):
                if m.group(1):
                    if m.group(2).lower() in stack:
                        while stack and stack.pop() != m.group(2).lower():
                            pass
                else:
                    stack.append(m.group(2).lower())
            out.append(part)
            continue
        if stack or "RFC" not in part:
            out.append(part)
            continue

        def one(m):
            rows = targets.get(m.group(1))
            if rows is None:
                return m.group(0)
            frag = ""
            if m.group(2):
                sec = m.group(2)
                frag = next((f"#{rid}" for clauses, rid in rows
                             if any(c == sec or c.startswith(sec + ".") for c in clauses)), "")
            return f'<a class="rfc" href="{prefix}{m.group(1)}.html{frag}">{m.group(0)}</a>'
        out.append(RFC_TEXT.sub(one, part))
    return "".join(out)


def lock_icon(body):
    """The mark of a security-sensitive option (a character in the Markdown) as an icon with its words."""
    return body.replace("\N{LOCK}", '<span class="lock"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4 7V5a4 4 0 0 1 8 0v2h1v8H3V7zm2 0h4V5a2 '
                        '2 0 0 0-4 0z"/></svg><span class="sr">security-sensitive</span></span>')


def release_parts(tokens):
    """The parts of the changelog's page, one per release (its "## " headings), as render_guide's cuts: "[0.3.0] -
    2027-01-02" is changelog-0-3-0, "0.3.0 (2027-01-02)". A heading with nothing below it ("[Unreleased]" in a
    release's own changelog) is left out."""
    at = [i for i, t in enumerate(tokens) if t.type == "heading_open" and t.tag == "h2"] + [len(tokens)]
    out = []
    for a, b in zip(at, at[1:]):
        text = inline_text(tokens[a + 1])
        name, _, date = text.partition(" - ")
        name = name.strip("[]")
        key = re.sub(r"[^a-z0-9]+", "-", name.split()[0].lower()).strip("-")
        if b > a + 3 and key:
            out.append((f"{HISTORY}-{key}", f"{name} ({date})" if date else name, a, b))
    return out


def label_cells(tokens):
    """A table of three columns or more gets class cards, each of its cells its column's name (data-label): the phone
    layout of STYLE shows a row as a card. No label where the cell repeats it (a column of one mark). A table of options
    (seven columns, the last a description) also gets class options: the description on a line of its own. Its roles are
    written out, as a browser drops those of a table laid out otherwise."""
    heads, table, col = [], None, 0
    for i, tok in enumerate(tokens):
        if tok.type == "table_open":
            heads, table = [], tok
        elif tok.type == "tr_open":
            col = 0
        elif tok.type == "th_open":
            heads.append(inline_text(tokens[i + 1]))
        elif tok.type == "tbody_open" and len(heads) > 2:
            options = len(heads) == 7 and heads[-1] == "Description"
            table.attrSet("class", "cards options" if options else "cards")
            if options:
                roles, k = {"table_open": "table", "thead_open": "rowgroup", "tbody_open": "rowgroup", "tr_open": "row",
                            "th_open": "columnheader", "td_open": "cell"}, tokens.index(table)
                while tokens[k].type != "table_close":
                    if tokens[k].type in roles:
                        tokens[k].attrSet("role", roles[tokens[k].type])
                    k += 1
        elif tok.type == "td_open":
            label = heads[col] if len(heads) > 2 and col < len(heads) else ""
            if label and label != "\N{LOCK}" and label != inline_text(tokens[i + 1]):   # the lock has its words (lock_icon)
                tok.attrSet("data-label", label if label.endswith("?") else label + ":")
            col += 1


def render_guide(src, dst, version, ref, banner="", rfc=None, borrowed_nav=False):
    from markdown_it import MarkdownIt

    md = MarkdownIt("commonmark", {"html": True, "highlight": highlight}).enable(["table", "strikethrough"])
    names = sorted(f[:-3] for f in os.listdir(src) if f.endswith(".md"))
    if "index" in names:
        sys.exit("site.py: index.md would replace the guide's own index page: rename it")
    generated = generated_pages(src, names)
    names = names + sorted(generated)
    # a generated page nav.toml lists but this tree cannot make (an older tag with the workflow's nav.toml) is left out
    listed = _nav_listed(src)
    groups, about = load_nav(src, sorted(set(names) | {g for g in GENERATED if g in listed}), borrowed_nav)
    groups = [(t, [p for p in ps if p not in GENERATED or p in generated], was) for t, ps, was in groups]
    groups = [g for g in groups if g[1]]
    order = [p for _, ps, _ in groups for p in ps]
    splits = load_splits(src, names)
    rfcs = rfc_targets(rfc) if rfc else {}
    parsed, source = {}, {}
    for name in order:
        text = generated[name] if name in generated else open(os.path.join(src, name + ".md"), encoding="utf-8").read()
        text = re.sub(r"\A<!--.*?-->\s*", "", text, flags=re.S)   # the licence header comment
        text = GUIDE_MARKER.sub("", text)   # the `// guide:<page>:<name>` lines that tie a code block to its test
        source[name] = text.split("\n")
        tokens = md.parse(text)
        label_cells(tokens)
        title, outline = None, []   # outline: (tag, id, text, token index)
        seen = {i: 1 for i in FIXED_IDS | {f"navgroup-{n}" for n in range(1, len(groups) + 1)}}
        for i, tok in enumerate(tokens):
            if tok.type == "heading_open":
                inline = tokens[i + 1]
                base = slug(inline.content) or "section"
                k = seen.get(base, 0)
                seen[base] = k + 1
                hid = base if k == 0 else f"{base}-{k}"
                tok.attrSet("id", hid)
                if tok.tag == "h1" and title is None:
                    title = inline_text(inline)
                if tok.tag in ("h2", "h3"):
                    outline.append((tok.tag, hid, inline_text(inline), i))
        parsed[name] = (title or name, tokens, outline)
    # the split pages: [(part, title, first token, end token)] by where their heading is; anchors: {page: {id: part}}
    cuts, anchors, part_of = {}, {}, {}
    for page_name, parts in splits.items():
        if page_name not in parsed:
            continue
        _, tokens, _ = parsed[page_name]
        h2 = {t.attrGet("id"): i for i, t in enumerate(tokens) if t.type == "heading_open" and t.tag == "h2"}
        found = []
        for part, ptitle, first in parts:
            if first not in h2:
                print(f"site.py: {NAV}: '{page_name}' has no section #{first}: part {part} left out", file=sys.stderr)
                continue
            found.append((h2[first], part, ptitle))
        found.sort()
        cuts[page_name] = [(part, ptitle, at, found[k + 1][0] if k + 1 < len(found) else len(tokens))
                           for k, (at, part, ptitle) in enumerate(found)]
    if HISTORY in parsed:
        cuts[HISTORY] = release_parts(parsed[HISTORY][1])
    for page_name in cuts:
        tokens = parsed[page_name][1]
        for part, _, a, b in cuts[page_name]:
            part_of[part] = page_name
            for t in tokens[a:b]:
                if t.type == "heading_open" or t.type == "html_block" or t.type == "inline":
                    for hid in ([t.attrGet("id")] if t.type == "heading_open" else
                                re.findall(r'\bid="([^"]+)"', t.content or "")):
                        anchors.setdefault(page_name, {})[hid] = part
    def relocate(url, here):
        """A link after rewrite, sent to the part that now holds its anchor; here: the part or page it is on."""
        target, _, frag = (url or "").partition("#")
        if not frag or SCHEME.match(url):
            return url
        page_name = target[:-5] if target.endswith(".html") and "/" not in target else None
        if not target:
            page_name = part_of.get(here, here)
        owner = anchors.get(page_name, {}).get(frag, page_name) if page_name else None
        if owner is None or (not target and owner == here):
            return url
        return f"{owner}.html#{frag}"

    def md_link(url, here):
        """A link of a page for its Markdown copy: where the page's own leads, a page of the guide as its Markdown."""
        return re.sub(r"^([a-z0-9-]+)\.html(?=#|$)", r"\1.md", relocate(rewrite(url, src, names, ref), here))

    def markdown(here, lines, head="", tail=""):
        """The Markdown copy of the page `here` (here.md, beside here.html): head, its lines of the source with the links
        resolved, tail."""
        body = outside_code("\n".join(lines), lambda s: re.sub(r"<!--.*?-->\n?", "", s, flags=re.S))
        body = outside_code(body, lambda s: MD_LINK.sub(lambda m: m.group(1) + md_link(m.group(2), here) + m.group(3), s), spans=True)
        write(os.path.join(dst, here + ".md"), f"{head}{body.strip()}\n{tail}\n---\n\nKuicksilver {version} documentation. "
              "All pages: [index.md](index.md).\n")

    for name in order:
        title, tokens, outline = parsed[name]
        line = lambda i: tokens[i].map[0] if i < len(tokens) else len(source[name])
        first = cuts[name][0][2] if cuts.get(name) else len(tokens)
        parts = "".join(f"- [{ptitle}]({part}.md)" + ("" if name == HISTORY else ": " + "; ".join(
            text for tag, _, text, i in outline if a <= i < b and tag == "h2")) + "\n" for part, ptitle, a, b in cuts.get(name, []))
        markdown(name, source[name][:line(first)],
                 tail=f"\n## {'Releases' if name == HISTORY else 'The parts of this page'}\n\n{parts}" if parts else "")
        for part, ptitle, a, b in cuts.get(name, []):
            top = f"# Changes: {ptitle}" if name == HISTORY else f"# {ptitle}"
            markdown(part, source[name][line(a) + (name == HISTORY):line(b)], f"{top}\n\nPart of [{title}]({name}.md).\n\n")

    pages = {}
    for name in order:
        title, tokens, outline = parsed[name]
        bounds = [(name, title, 0, cuts[name][0][2] if cuts.get(name) else len(tokens))] + \
                 [(part, ptitle, a, b) for part, ptitle, a, b in cuts.get(name, [])]
        for here, ptitle, a, b in bounds:
            for tok in tokens[a:b]:
                if tok.type == "inline":
                    for child in tok.children or []:
                        if child.type == "link_open":
                            child.attrSet("href", relocate(rewrite(child.attrGet("href"), src, names, ref), here))
        for i, tok in enumerate(tokens):
            if tok.type == "inline":
                if i >= 2 and tokens[i - 1].type == "paragraph_open" and tokens[i - 2].type == "list_item_open":
                    task(tokens[i - 2], tok)
                for child in tok.children or []:
                    if child.type == "image":
                        child.attrSet("src", rewrite(child.attrGet("src"), src, names, ref, raw=True))

        def render(a, b):
            body = lock_icon(link_rfcs(md.renderer.render(tokens[a:b], md.options, {}), rfcs))
            # a "#" link after every h2-h4, shown on hover or focus
            return HEADING.sub(lambda m: f'<{m[1]} id="{m[2]}">{m[3]} <a class="anchor" href="#{m[2]}" '
                                         f'aria-label="Link to this section">#</a></{m[1]}>', body)
        if not cuts.get(name):
            pages[name] = (title, render(0, len(tokens)), [o[:3] for o in outline])
            continue
        # the overview keeps every id that moved (as an entry of its list of parts) and the page script sends a
        # link to one on to its part
        intro_end = bounds[0][3]
        items = []
        for part, ptitle, a, b in cuts[name]:
            h2s = [(hid, text) for tag, hid, text, i in outline if a <= i < b and tag == "h2"]
            spans = "".join(f'<span id="{hid}"></span>' for hid in sorted(k for k, v in anchors[name].items()
                                                                       if v == part and k not in dict(h2s)))
            if name == HISTORY:   # a part is one release: its heading is the page's title, its sections are the kinds of change
                items.append(f'<li id="{h2s[0][0]}"><a href="{part}.html">{html.escape(ptitle)}</a>{spans}</li>')
                pages[part] = (f"Changes: {ptitle}", f'<div class="part-of">Part of <a href="{name}.html">{html.escape(title)}</a></div>\n'
                               f'<h1 id="{h2s[0][0]}">{html.escape(ptitle)}</h1>\n' + render(a + 3, b),
                               [o[:3] for o in outline if a < o[3] < b])
                continue
            secs = "".join(f'<li id="{hid}"><a href="{part}.html#{hid}">{html.escape(text)}</a></li>' for hid, text in h2s)
            items.append(f'<li><a href="{part}.html">{html.escape(ptitle)}</a>{spans}<ul>{secs}</ul></li>')
            pages[part] = (ptitle, f'<div class="part-of">Part of <a href="{name}.html">{html.escape(title)}</a></div>\n'
                                   f"<h1>{html.escape(ptitle)}</h1>\n" + render(a, b),
                           [o[:3] for o in outline if a <= o[3] < b])
        amap = html.escape(json.dumps({k: f"{v}.html" for k, v in sorted(anchors[name].items())}, separators=(",", ":")))
        # near the top too: the intro of a long page can run to screens before the full list at its end
        short = ('<nav class="parts-short" aria-label="The parts of this page"><p><strong>In parts:</strong> '
                 + " · ".join(f'<a href="{part}.html">{html.escape(ptitle)}</a>' for part, ptitle, _, _ in cuts[name])
                 + ' · <a href="#parts-of-this-page">all sections</a></p></nav>\n')
        intro = render(0, intro_end)
        if name == HISTORY:   # short: its list of releases is in view
            pages[name] = (title, intro + f'<h2 id="parts-of-this-page">Releases</h2>\n<ul class="parts" data-anchors="{amap}">'
                           + "".join(items) + "</ul>\n", [])
            continue
        m = re.search(r"</h1>\s*(?:<p>.*?</p>\s*)?", intro, re.S)
        intro = intro[:m.end()] + short + intro[m.end():] if m else short + intro
        pages[name] = (title, intro + '<h2 id="parts-of-this-page">The parts of this page</h2>\n'
                       f'<ul class="parts" data-anchors="{amap}">' + "".join(items) + "</ul>\n",
                       [o[:3] for o in outline if o[3] < intro_end] + [("h2", "parts-of-this-page", "The parts of this page")])
    os.makedirs(dst, exist_ok=True)
    write(os.path.join(dst, ANCHOR_MAP), json.dumps(anchors, indent=1, sort_keys=True) + "\n")
    titles = {"index": "Overview", **{n: t for n, (t, _, _) in pages.items()}}
    family = {n: [c[0] for c in cuts.get(n, [])] for n in order}
    sequence = ["index"] + [p for n in order for p in [n] + family[n]]

    def nav(current):
        def link(n):
            mark = ' aria-current="page"' if n == current else ""
            return f'<a href="{n}.html"{mark}>{html.escape(titles[n])}</a>'

        parts = [f'<ul><li>{link("index")}</li></ul>']
        for gi, (gtitle, ps, _) in enumerate(groups, 1):
            def item(p):
                # the releases of the changelog only on its own pages: their list grows with every release
                sub = "".join(f"<li>{link(c)}</li>" for c in family[p] if p != HISTORY or current in [p, *family[p]])
                return f"<li>{link(p)}" + (f'<ul class="sub">{sub}</ul>' if sub else "") + "</li>"
            parts.append(f'<span class="group" id="navgroup-{gi}">{html.escape(gtitle)}</span>'
                         f'<ul aria-labelledby="navgroup-{gi}">' + "".join(item(p) for p in ps)
                         + (f'<li><a href="{RFC_INDEX}">RFC compliance</a></li>' if rfcs and gi == len(groups) else "") + "</ul>")
        return (f'<nav class="pages" aria-label="Guide pages"><details class="sidebar"><summary>Guide pages</summary>'
                + "".join(parts) + "</details></nav>")

    def toc(outline):
        if len(outline) < 2:
            return ""
        items = "".join(f'<li class="{tag}"><a href="#{hid}">{html.escape(text)}</a></li>' for tag, hid, text in outline)
        return (f'<aside class="toc"><nav aria-labelledby="toc-title"><p class="title" id="toc-title">On this page</p>'
                f"<ul>{items}</ul></nav></aside>")

    def pager(current):
        i = sequence.index(current)
        links = []
        if i > 0:
            p = sequence[i - 1]
            links.append(f'<a rel="prev" href="{p}.html"><span>Previous</span>{html.escape(titles[p])}</a>')
        if i + 1 < len(sequence):
            n = sequence[i + 1]
            links.append(f'<a rel="next" href="{n}.html"><span>Next</span>{html.escape(titles[n])}</a>')
        return f'\n<nav class="pager" aria-label="Previous and next page">{"".join(links)}</nav>'

    for name, (title, body, outline) in pages.items():
        write(os.path.join(dst, name + ".html"),
              page(f"{title} - Kuicksilver {version}", version, body + pager(name), nav(name), banner=banner, toc=toc(outline),
                   markdown=name + ".md", section="start" if f"guide/{name}.html" == QUICKSTART else
                   "changelog" if name in [HISTORY, *family.get(HISTORY, [])] else "guide"))
    sections, outline = [], []
    for gi, (gtitle, ps, was) in enumerate(groups, 1):
        gid = slug(gtitle) or "section"
        outline.append(("h2", gid, gtitle))
        rows = "".join(f'<dt><a href="{n}.html">{html.escape(titles[n])}</a></dt><dd>{html.escape(about.get(n, ""))}</dd>' for n in ps)
        if rfcs and gi == len(groups):
            rows += f'<dt><a href="{RFC_INDEX}">RFC compliance</a></dt><dd>Every tracked requirement with its code and tests.</dd>'
        old = "".join(f'<span id="{a}"></span>' for a in was)
        sections.append(f'<h2 id="{gid}">{html.escape(gtitle)}</h2>\n{old}<dl class="links wide">{rows}</dl>\n')
    if version.endswith("-SNAPSHOT") or banner:   # never on Maven Central
        dep = ('<p>This is a development build: its artifacts are not on Maven Central. The dependency of the newest '
               'release is on <a href="../../index.html">the landing page</a>.</p>\n')
    else:
        dep = (f'<p>The dependency, with the BOM for the versions of all modules:</p>\n<pre><code class="language-kotlin">'
               f'{highlight(INSTALL.format(v=version), "kotlin")}</code></pre>\n')
    body = (f"<h1>Kuicksilver {html.escape(version)} guide</h1>\n"
            f'<p>New here? Start with the <a href="{order[0]}.html">{html.escape(titles[order[0]])}</a>. '
            'The <a href="../api/index.html">API reference</a> documents every public declaration.</p>\n'
            + dep + "".join(sections))
    write(os.path.join(dst, "index.html"),
          page(f"Guide - Kuicksilver {version}", version, body + pager("index"), nav("index"), banner=banner, toc=toc(outline),
               markdown="index.md"))
    listed = "".join(f"\n## {gtitle}\n\n" + "".join(
        f"- [{titles[n]}]({n}.md)" + (f": {about[n]}" if n in about else "") + "\n"
        + "".join(f"  - [{titles[c]}]({c}.md)\n" for c in family[n]) for n in ps) for gtitle, ps, _ in groups)
    dep = ("A development build: its artifacts are not on Maven Central.\n" if version.endswith("-SNAPSHOT") or banner else
           f"```kotlin\n{INSTALL.format(v=version)}\n```\n")
    write(os.path.join(dst, "index.md"), f"# Kuicksilver {version} guide\n\n{dep}{listed}")
    here = os.path.basename(os.path.dirname(os.path.abspath(dst)))
    for name in LLMS_FILES:   # the tree's own files, their links to the pages of this version
        try:
            with open(os.path.join(src, "..", "..", name), encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue

        def site_link(m):
            path, frag = m.group(1), m.group(2) or ""
            if path in LLMS_FILES:
                return f"{SITE}{here}/{path}" if os.path.isfile(os.path.join(src, "..", "..", path)) else m.group(0)
            url = md_link(posixpath.relpath(path or ".", "docs/guide") + frag, "")
            return url if SCHEME.match(url) else f"{SITE}{here}/guide/{url}"
        text = MAIN_LINK.sub(site_link, text)
        if name in ("llms.txt", "llms-small.txt"):
            what = f"the development build of the main branch ({version})" if banner else f"Kuicksilver {version}"
            text = re.sub(r"^(> .*\n)", lambda m: f"{m.group(1)}\nVersion: this file describes {what}. All versions: {SITE}\n",
                          text, count=1, flags=re.M)
        write(os.path.join(dst, "..", name), text)


def render_rfc(src, dst, version, ref, guide_dst=None, banner=""):
    """OUT/V/rfc/: the pages of tools/docs/rfc_blocks.py made from src (docs/spec/rfc-compliance.json); nothing without
    it. A note's page links the guide pages that name its RFC (guide_dst: the rendered guide)."""
    if not src or not os.path.isfile(src):
        return False
    rb = rfc_blocks()
    with open(src, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("schema") != rb.SCHEMA:   # a tag's data of another schema than this generator reads
        print(f"site.py: {src} has schema {data.get('schema')}, not {rb.SCHEMA}: no RFC section", file=sys.stderr)
        return False
    os.makedirs(dst, exist_ok=True)
    shutil.copyfile(src, os.path.join(dst, "rfc-compliance.json"))
    guides = {}
    if guide_dst and os.path.isdir(guide_dst):
        for f in sorted(os.listdir(guide_dst)):
            if f.endswith(".html") and f != "index.html":
                text = open(os.path.join(guide_dst, f), encoding="utf-8").read()
                t = re.search(r"<h1[^>]*>(.*?)</h1>", text, re.S)
                guides[f] = (re.sub(r"<[^>]+>", "", t.group(1)).strip() if t else f[:-5], text)
    style = STYLE + rb.STYLE

    def wrap(title, body):
        return document(title, header("../../", "../", "guide", version), body, head=NOINDEX if banner else "",
                        banner=banner, style=style)

    for n in data["notes"]:
        stem = n["file"].rsplit("/", 1)[-1][:-3]
        num = n["rfc"].removeprefix("RFC ")
        links = [(t, f"../guide/{f}") for f, (t, text) in guides.items()
                 if re.search(rf"\bRFC[ \u00a0]{re.escape(num)}\b", text)]
        write(os.path.join(dst, stem + ".html"),
              wrap(f"{n['rfc']} compliance - Kuicksilver {version}", rb.page_note(n, REPO, ref, links)))
    write(os.path.join(dst, "index.html"), wrap(f"RFC compliance - Kuicksilver {version}", rb.page_index(data, REPO, ref)))
    return True


def task(item_open, inline):
    """GitHub task list items: '[ ] ' / '[x] ' at the start of a list item becomes a disabled checkbox."""
    m = re.match(r"^\[([ xX])\] ", inline.content)
    if not m or not inline.children or inline.children[0].type != "text":
        return
    first = inline.children[0]
    first.content = first.content[4:]
    from markdown_it.token import Token

    box = Token("html_inline", "", 0)
    box.content = f'<input type="checkbox" disabled{" checked" if m.group(1) != " " else ""}> '
    inline.children.insert(0, box)
    item_open.attrSet("class", "task")


def rewrite(url, src, names, ref, raw=False):
    """Guide page links stay in the site (x.md -> x.html); other repository paths go to GitHub at the docs' ref."""
    if not url or url.startswith("#") or SCHEME.match(url):
        return url
    path, _, frag = url.partition("#")
    frag = "#" + frag if frag else ""
    target = posixpath.normpath(posixpath.join("docs/guide", path))
    if target.startswith("docs/guide/") and target.endswith(".md") and target[len("docs/guide/"):-3] in names:
        return target[len("docs/guide/"):-3] + ".html" + frag
    shown = generated_target(target, frag[1:], names)
    if shown:
        return shown
    repo_root = os.path.normpath(os.path.join(src, "..", ".."))
    kind = "tree" if os.path.isdir(os.path.join(repo_root, target)) else "blob"
    return f"{REPO}/{kind}/{ref}/{target}{'?raw=true' if raw else ''}{frag}"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def write_if_changed(path, text):
    try:
        if open(path, encoding="utf-8").read() == text:
            return
    except OSError:
        pass
    write(path, text)


# ------------------------------------------------------------------------------------------- versions and the landing page
def site_versions(out, required=True):
    """Every version directory of the site, newest first (dev first): [{dir, kind, date, latest}], and the dir /latest/
    copies: the newest final release; without one the newest prerelease; without one dev; without one the newest
    -SNAPSHOT build. A site without one ends the program, or, with required=False, gives [] and None."""
    names = sorted((d for d in os.listdir(out) if VERSION.match(d) and os.path.isdir(os.path.join(out, d))), key=version_key)
    entries = []
    dev = None
    try:
        with open(os.path.join(out, DEV, "snapshot.json"), encoding="utf-8") as f:
            dev = json.load(f)
    except (OSError, ValueError):
        pass
    if isinstance(dev, dict):
        entries.append({"dir": DEV, "kind": "dev", "date": str(dev.get("date", ""))[:10], "sha": str(dev.get("sha", "")),
                        "version": str(dev.get("version", ""))})
    for v in reversed(names):
        date = ""
        try:
            with open(os.path.join(out, v, "version.json"), encoding="utf-8") as f:
                date = str(json.load(f).get("date", ""))[:10]
        except (OSError, ValueError, AttributeError):
            pass
        entries.append({"dir": v, "kind": kind_of(v), "date": date, "version": v})
    if not entries and required:
        sys.exit(f"site.py: no version directory in {out}")
    latest = None
    for kind in ("final", "prerelease", "dev", "snapshot"):
        latest = next((e["dir"] for e in entries if e["kind"] == kind), None)
        if latest:
            break
    for e in entries:
        e["latest"] = e["dir"] == latest
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", e["date"]):
            e["date"] = ""
    return entries, latest


def badges(e, labels=LABELS):
    out = f'<span class="badge {e["kind"]}">{html.escape(labels["badge." + e["kind"]])}</span>'
    return out + (f' <span class="badge latest">{html.escape(labels["badge.latest"])}</span>' if e["latest"] else "")


def menu_groups(entries, current=None):
    """The versions the menu lists, in groups: the development builds (dev, the snapshot of main's tip, and the newest
    -SNAPSHOT build), the newest prerelease while it is newer than the newest final release, and every final release;
    an older prerelease or -SNAPSHOT build only when it is the current page's (the landing page lists them all)."""
    finals = [e for e in entries if e["kind"] == "final"]
    newest_final = version_key(finals[0]["dir"]) if finals else None
    pick = {}
    dev = [e for e in entries if e["kind"] == "dev"] + [e for e in entries if e["kind"] == "snapshot"][:1]
    pre = [e for e in entries if e["kind"] == "prerelease"][:1]
    pre = [e for e in pre if newest_final is None or version_key(e["dir"]) > newest_final]
    for e in dev + pre + finals:
        pick[e["dir"]] = e
    groups = [("nav.groupDev", dev), ("nav.groupPre", pre), ("nav.groupRel", finals)]
    if current and current not in pick:
        groups.insert(0, ("nav.groupThis", [e for e in entries if e["dir"] == current]))
    return [(k, g) for k, g in groups if g]


def where_label(e, labels=LABELS):
    """What a page's version is, beside its number: the kind badge, for dev the commit of main it was built from."""
    if e["kind"] == "dev" and e.get("sha"):   # its name says dev already
        return (f'<span class="devof">{html.escape(labels["nav.devOf"])} <code>{html.escape(e["sha"][:7])}</code></span>'
                + (f' <span class="badge latest">{html.escape(labels["badge.latest"])}</span>' if e["latest"] else ""))
    return badges(e, labels)


def parent_page(out, d, rel):
    """For a part of a split guide page (guide/quic-connections.html of version d), the page it is a part of."""
    m = re.fullmatch(r"guide/([a-z0-9-]+)\.html", rel)
    if not m or not d:
        return None
    try:
        with open(os.path.join(out, d, "guide", ANCHOR_MAP), encoding="utf-8") as f:
            return next((f"guide/{p}.html" for p, parts in json.load(f).items() if m.group(1) in parts.values()), None)
    except (OSError, ValueError, AttributeError):
        return None


def switcher(out, entries, current=None, rel=None, labels=LABELS, base=""):
    """The version menu of a page at <current>/<rel> (each version links to the same page where it has one, else to the
    page this one is a part of, else to its section's or the version's index, and says that it lacks the page); without
    rel, a landing page's, from which the site's root is base (each version's index). The summary names the page's
    version and what it is (final, latest, prerelease, dev of a commit); a page of anything but the latest version links
    the latest release's same page beside it."""
    up = "../" * (rel.count("/") + 1) if rel else base
    esc = html.escape
    parent = parent_page(out, current, rel) if rel else None

    def target(d):
        """The page of version d a reader of this one goes to, and whether it is this same page."""
        def has(p):
            return bool(p) and os.path.isfile(os.path.join(out, d, p))
        if not rel or has(rel):
            return rel or "index.html", True
        section = rel.rsplit("/", 1)[0] + "/index.html"   # verify/, rfc/, ru/verify/; the guide's is the version's index
        return next((p for p in (parent, None if rel.startswith("guide/") else section) if has(p)), "index.html"), False
    items = []
    for key, group in menu_groups(entries, current):
        # a group a screen reader announces by its name (the visible label is the same text, not read twice)
        rows = []
        for e in group:
            mark = ' aria-current="true"' if e["dir"] == current else ""
            page, same = target(e["dir"])
            lacks = "" if same else f' <span class="missing">{esc(labels["nav.missing"])}</span>'
            rows.append(f'<li><a href="{up}{e["dir"]}/{page}"{mark}><span>{esc(e["dir"])}</span>'
                        f'{where_label(e, labels)}{lacks}</a></li>')
        items.append(f'<li class="group"><span class="group-label" aria-hidden="true">{esc(labels[key])}</span>'
                     f'<ul role="group" aria-label="{esc(labels[key])}">{"".join(rows)}</ul></li>')
    items.append(f'<li class="all"><a href="{up}index.html">{esc(labels["nav.allVersions"])}</a></li>')
    me = next((e for e in entries if e["dir"] == current), None)
    label = (f'<span class="sr">{esc(labels["nav.version"])} </span>{esc(current)}' if current
             else esc(labels["nav.versions"]))
    if me:
        label += " " + where_label(me, labels)
    newer = ""
    latest = next((e for e in entries if e["latest"]), None)
    if me and latest and not me["latest"] and latest["kind"] == "final":
        newer = (f' <a class="newer" href="{up}{latest["dir"]}/{target(latest["dir"])[0]}">'
                 f'{esc(labels["nav.newer"])} {esc(latest["dir"])}</a>')
    return f'<details class="versions"><summary>{label}</summary><ul>{"".join(items)}</ul></details>{newer}'


def version_index(out, e):
    """<dir>/index.html: the version's own address leads to its guide."""
    d = e["dir"]
    verify = os.path.isfile(os.path.join(out, d, "verify", "index.html"))
    return ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"<title>Kuicksilver {html.escape(d)}</title>\n" + (NOINDEX if e["kind"] == "dev" else "")
            + '<meta http-equiv="refresh" content="0; url=guide/index.html">\n'
            f"<style>{STYLE}</style>\n</head>\n<body>\n<main id=\"content\">\n"
            f'<h1>Kuicksilver {html.escape(d)}</h1>\n<p><a href="guide/index.html">Guide</a> · '
            '<a href="api/index.html">API reference</a>'
            + (' · <a href="verify/index.html">How we verify</a>' if verify else "")
            + ' · <a href="../index.html">All versions</a></p>\n</main>\n</body>\n</html>\n')


class Outline(HTMLParser):
    """The searchable outline of a generated page: its h1, the h2/h3 with an id, the first paragraph and the inline code
    of each section (exception names, error messages, option and property names; not code blocks), all inside <main>
    but outside its nav, aside, script and style elements and the heading links."""
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.skip, self.main = [], None, None
        self.title, self.heads, self.para = "", [], None
        self.cur = None   # [tag, id, text parts] of the heading or first paragraph being read
        self.section, self.code, self.pre, self.codes = "", None, 0, {}   # inline code per section id ("" before any)

    def handle_starttag(self, tag, attrs):
        if tag in self.VOID:
            return
        a = dict(attrs)
        self.stack.append(tag)
        if tag == "main" and self.main is None:
            self.main = len(self.stack)
        if self.main in (None, -1) or self.skip is not None:
            return
        if tag in ("nav", "aside", "script", "style") or "anchor" in (a.get("class") or "").split():
            self.skip = len(self.stack)
            return
        if tag == "pre":
            self.pre += 1
        elif tag == "code" and not self.pre and self.code is None:
            self.code = [len(self.stack), []]
        elif self.cur is None and (tag == "h1" and not self.title or tag in ("h2", "h3") and a.get("id")
                                   or tag == "p" and self.para is None):
            self.cur = [tag, a.get("id"), [], len(self.stack)]
            if tag in ("h2", "h3"):
                self.section = a.get("id")

    def handle_endtag(self, tag):
        if tag in self.VOID or tag not in self.stack:
            return
        while self.stack:
            depth = len(self.stack)
            open_tag = self.stack.pop()
            if self.skip == depth:
                self.skip = None
            if open_tag == "pre" and self.pre and self.skip is None:
                self.pre -= 1
            if self.code and self.code[0] == depth:
                term = re.sub(r"\s+", " ", "".join(self.code[1])).strip()
                if 2 < len(term) <= 120:
                    terms = self.codes.setdefault(self.section, [])
                    if term not in terms:
                        terms.append(term)
                self.code = None
            if self.cur and self.cur[3] == depth:
                text = re.sub(r"\s+", " ", "".join(self.cur[2])).strip()
                if self.cur[0] == "h1":
                    self.title = text
                elif self.cur[0] == "p":
                    self.para = text
                elif text:
                    self.heads.append([self.cur[1], text])
                self.cur = None
            if self.main == depth:
                self.main = -1   # done: only the first main
            if open_tag == tag:
                break

    def handle_data(self, data):
        if self.skip is None and self.main not in (None, -1):
            if self.cur is not None:
                self.cur[2].append(data)
            if self.code is not None:
                self.code[1].append(data)

    def code_terms(self, per_section=600, limit=12000):
        """{section id: its inline code, space-separated}: at most per_section characters a section and limit a page
        (the search index is loaded on the first search only, but every page of a version shares it)."""
        out, used = {}, 0
        for sec, terms in self.codes.items():
            text = " ".join(terms)[: min(per_section, max(0, limit - used))]
            if text:
                out[sec] = text
                used += len(text)
        return out


def snippet(text, limit=160):
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut + "…"


def search_index(base):
    """search-index.js of a version directory: the guide pages (each with nav.toml's line about it) but its index, the English "How we verify" pages and the
    RFC pages (a search for "RFC 9000" or a section's title finds its requirements)."""
    entries, about = [], {}
    try:   # what nav.toml says of each page: the lines of the guide's index page
        with open(os.path.join(base, "guide", "index.html"), encoding="utf-8", errors="replace") as fh:
            about = dict(re.findall(r'<dt><a href="([a-z0-9-]+\.html)">[^<]*</a></dt><dd>([^<]+)</dd>', fh.read()))
    except OSError:
        pass
    for section in ("guide", "verify", "rfc"):
        d = os.path.join(base, section)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if not f.endswith(".html") or (section == "guide" and f == "index.html"):
                continue
            p = Outline()
            p.feed(open(os.path.join(d, f), encoding="utf-8", errors="replace").read())
            p.close()
            entry = {"u": f"{section}/{f}", "s": section, "t": p.title or f[:-5], "h": p.heads, "x": snippet(p.para or "")}
            if section == "guide" and f in about:
                entry["a"] = html.unescape(about[f])
            codes = {} if section == "guide" and f.startswith(HISTORY) else p.code_terms()   # it names every option ever changed
            if codes:
                entry["k"] = codes   # an older page script ignores it
            entries.append(entry)
    return "window.kslSearchIndex = " + json.dumps(entries, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + ";\n"


def refresh_api(base, d):
    """The API reference of the version directory base with api_page on every page: once, then its index says it is done."""
    api = os.path.join(base, "api")
    try:
        with open(os.path.join(api, "index.html"), encoding="utf-8", errors="replace") as f:
            if API_HEAD in f.read():
                return
        guides = {f[:-5] for f in os.listdir(os.path.join(base, "guide")) if f.endswith(".html")}
    except OSError:
        return
    pages = [os.path.join(r, f) for r, _, files in os.walk(api) for f in files if f.endswith(".html")]
    for path in sorted(pages, key=lambda p: (p == os.path.join(api, "index.html"), p)):   # the index last: a run cut short starts again
        page = os.path.relpath(path, api).replace(os.sep, "/")
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()
        new = api_page(text, "../" * (page.count("/") + 1), d, page, guides)
        if new != text:
            write(path, new)


def refresh(out, entries):
    """What every version's pages show of the others: the version switcher and the "How we verify" link in their
    headers, the version's index page and its search index; the version its install snippets name, and the corrections to
    its pages. Pages without the markers (built by an older site.py) are left as they are, and so is an API page once it
    has its way back to the site."""
    for e in entries:
        d = e["dir"]
        base = os.path.join(out, d)
        write_if_changed(os.path.join(base, "index.html"), version_index(out, e))
        refresh_api(base, d)
        install = install_version(d, entries)
        fixes = [c for c in corrections() if c["version"] == d]
        seen = {}   # correction -> whether a page it is for has its text, corrected before or now

        def correct(rel, text):
            for i, c in enumerate(fixes):
                if fnmatch.fnmatchcase(rel, c["page"]):
                    seen[i] = seen.get(i, False) or c["find"] in text or c["replace"] in text
                    text = text.replace(c["find"], c["replace"])
            return text
        has_start = os.path.isfile(os.path.join(base, QUICKSTART))
        has_verify = os.path.isfile(os.path.join(base, "verify", "index.html"))
        has_changes = os.path.isfile(os.path.join(base, CHANGELOG))
        marked = False
        for root, dirs, files in os.walk(base):
            if root == base:
                dirs[:] = [x for x in dirs if x != "api"]
            dirs.sort()
            for f in sorted(files):
                if not f.endswith(".html"):
                    continue
                path = os.path.join(root, f)
                rel = os.path.relpath(path, base).replace(os.sep, "/")
                if rel == "index.html":
                    continue
                text = open(path, encoding="utf-8", errors="replace").read()
                if "<!--ksl:" not in text:
                    continue
                marked = True
                vroot = "../" * rel.count("/")
                lang = re.search(r'<html lang="([^"]*)"', text)
                labels = labels_for(lang.group(1) if lang else "en")

                def region(m):
                    if m.group(1) == "versions":
                        inner = switcher(out, entries, d, rel, labels)
                    elif m.group(1) == "start":
                        here = ' aria-current="true"' if rel == QUICKSTART else ""
                        inner = f'<a href="{vroot}{QUICKSTART}"{here}>{html.escape(labels["nav.start"])}</a>' if has_start else ""
                    elif m.group(1) == "changelog":
                        here = ' aria-current="true"' if re.fullmatch(rf"guide/{HISTORY}(-[a-z0-9-]+)?\.html", rel) else ""
                        inner = f'<a href="{vroot}{CHANGELOG}"{here}>{html.escape(labels["nav.changelog"])}</a>' if has_changes else ""
                    else:
                        inner = (f'<a href="{vroot}verify/index.html">{html.escape(labels["nav.verify"])}</a>'
                                 if has_verify else "")
                    return f"<!--ksl:{m.group(1)}-->{inner}<!--/ksl:{m.group(1)}-->"

                def vlink(m):
                    page = m.group(1)
                    ok = os.path.isfile(os.path.join(base, "verify", page + ".html"))
                    inner = f'<a class="vlink" href="{vroot}verify/{page}.html">{html.escape(page)} results</a>' if ok else ""
                    return f"<!--ksl:vlink:{page}-->{inner}<!--/ksl:vlink-->"

                def glink(m):
                    page = m.group(1)
                    ok = os.path.isfile(os.path.join(base, "guide", page + ".html"))
                    label = labels.get("nav.guidePage", "In the guide")
                    inner = f'<a class="glink" href="{vroot}guide/{page}.html">{html.escape(label)}</a>' if ok else ""
                    return f"<!--ksl:glink:{page}-->{inner}<!--/ksl:glink-->"

                def slink(m):
                    kind, inner = m.group(1), ""
                    if kind == "rfc" and os.path.isfile(os.path.join(base, "rfc", "index.html")):
                        inner = f'<a class="slink" href="{vroot}rfc/index.html">{html.escape(labels.get("nav.rfcIndex", "RFC compliance"))}</a>'
                    elif kind == "dev" and d != "dev" and os.path.isfile(os.path.join(out, "dev", rel)):
                        inner = f'<a class="slink" href="{vroot}../dev/{rel}">{html.escape(labels.get("nav.devData", "dev"))}</a>'
                    return f"<!--ksl:slink:{kind}-->{inner}<!--/ksl:slink-->"

                text = SLINK.sub(slink, GLINK.sub(glink, VLINK.sub(vlink, REGION.sub(region, text))))
                if rel.startswith("guide/"):
                    text = text if rel.startswith(f"guide/{HISTORY}") else write_versions(text, install)
                    text = correct(rel, text)
                write_if_changed(path, text)
        copies = [os.path.join(base, "guide", f) for f in sorted(os.listdir(os.path.join(base, "guide")))
                  if f.endswith(".md")] if os.path.isdir(os.path.join(base, "guide")) else []
        for path in copies + [p for p in (os.path.join(base, n) for n in LLMS_FILES) if os.path.isfile(p)]:
            rel = os.path.relpath(path, base).replace(os.sep, "/")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            text = text if rel.startswith(f"guide/{HISTORY}") else write_versions(text, install, MD_FENCE)
            write_if_changed(path, correct(rel, text))
        for i in (i for i, found in seen.items() if not found):
            print(f"site.py: {d}/{fixes[i]['page']}: a correction of corrections.json finds nothing", file=sys.stderr)
        if marked:
            write_if_changed(os.path.join(base, SEARCH_INDEX), search_index(base))


INSTALL = ('implementation(platform("io.kuicksilver:kuicksilver-bom:{v}"))\n'
           'implementation("io.kuicksilver:kuicksilver-ktor-client") // the client\n'
           'implementation("io.kuicksilver:kuicksilver-ktor-server") // the server')
HOME = "docs/site/home.html"   # the English landing page's text; its header comment says what is filled in
# the landing page in other languages: short translations kept in the repository (docs/site/landing-<code>.html, a body
# fragment whose @GUIDE@, @REPO@ and @VERSION@ are filled in here), each at <prefix>index.html, and the files for
# language-model readers (llmstxt.org) copied to the site root; both from the checkout this script is in
SOURCE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LANDINGS = [("en", "", "English", None), ("ru", "ru/", "Русский", "docs/site/landing-ru.html"),
            ("zh-CN", "zh/", "简体中文", "docs/site/landing-zh-CN.html")]
CODE_BLOCK = re.compile(r'<pre><code class="language-(\w+)">(.*?)</code></pre>', re.S)


def guide_href(out, version_dir, prefix):
    """guide(name, fragment) for links into a version's guide: its page (or, for an anchor that moved to a part of a
    split page, that part, by the page's anchors.json) as prefix + file, None where the version has no such page."""
    base = os.path.join(out, version_dir, "guide")

    def guide(name, frag):
        if not os.path.isfile(os.path.join(base, name + ".html")):
            return None
        page = name
        try:
            with open(os.path.join(base, ANCHOR_MAP), encoding="utf-8") as f:
                page = json.load(f).get(name, {}).get(frag, name) if frag else name
        except (OSError, ValueError):
            pass
        if frag:   # an anchor the page does not have (renamed since): the page itself
            try:
                text = open(os.path.join(base, page + ".html"), encoding="utf-8", errors="replace").read()
            except OSError:
                text = ""
            if f'id="{frag}"' not in text:
                frag = ""
        return f"{prefix}{page}.html" + (f"#{frag}" if frag else "")
    return guide


def landings(root=SOURCE_ROOT):
    """The landing pages there are: (code, prefix, name, fragment text or None for English); a language whose source is
    missing is left out."""
    found = []
    for code, prefix, name, src in LANDINGS:
        if src is None:
            found.append((code, prefix, name, None))
            continue
        path = os.path.join(root, src)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                found.append((code, prefix, name, re.sub(r"\A<!--.*?-->\s*", "", f.read(), count=1, flags=re.S)))
    return found


def lang_switch(pages, current, root):
    """The language switch of the landing pages: a link to each one, relative from root (the site root as seen from the
    page)."""
    links = " ".join(f'<a hreflang="{c}" lang="{c}" href="{root}{p}index.html"'
                     + (' aria-current="page"' if c == current else "") + f">{html.escape(n)}</a>"
                     for c, p, n, _ in pages)
    return f'<nav class="lang" aria-label="Language">{links}</nav>' if len(pages) > 1 else ""


def fill(fragment, guide, version):
    """A landing body: its links filled in (guide(name, fragment) gives a guide page's address), its Kotlin blocks
    highlighted like the guide's."""
    body = re.sub(r"@GUIDE@([\w-]+)\.html(?:#([\w-]+))?", lambda m: html.escape(guide(m.group(1), m.group(2) or "")), fragment)
    body = body.replace("@REPO@", REPO).replace("@VERSION@", html.escape(version))
    return CODE_BLOCK.sub(lambda m: f'<pre><code class="language-{m.group(1)}">'
                          f'{highlight(html.unescape(m.group(2)), m.group(1)) or m.group(2)}</code></pre>', body)


def rows(body):
    """A landing body as the rows of STYLE's main.landing: what is above the first h2, then one per h2."""
    first, *rest = re.split(r"(?=<h2\b)", body.strip())
    out = [f"<section><div>\n{first.strip()}\n</div></section>\n"]
    for part in rest:
        head, text = part.split("</h2>", 1)
        out.append(f"<section>{head}</h2><div>\n{text.strip()}\n</div></section>\n")
    return "".join(out)


# a landing page links to a page of the version whose copy has this section: the quickstart that runs both programs is newer
# than 0.3.0-rc1's, so the development build's is linked until a release that has it is the newest
LANDING_NEEDS = {"quickstart": "4-run-the-client"}


def site_guide(out, latest, up=""):
    """guide(name, fragment) for the landing pages: the newest version's page; one it lacks, or has only without the
    section of LANDING_NEEDS (written since), from the development build, marked as such by its own banner; else its
    Markdown on GitHub, or the guide's start."""
    places = [guide_href(out, "latest" if d == latest else d, f"{up}{'latest' if d == latest else d}/guide/") for d in (latest, DEV)]

    def current(d, name):
        try:
            with open(os.path.join(out, d, "guide", name + ".html"), encoding="utf-8", errors="replace") as f:
                return f'id="{LANDING_NEEDS[name]}"' in f.read()
        except OSError:
            return False

    def guide(name, frag):
        first = places[::-1] if name in LANDING_NEEDS and not current(latest, name) and current(DEV, name) else places
        for place in first:
            found = place(name, frag)
            if found:
                return found
        source = GENERATED[name][1][0][0] if name in GENERATED else f"docs/guide/{name}.md"
        if os.path.isfile(os.path.join(SOURCE_ROOT, source)):
            return f"{REPO}/blob/main/{source}" + (f"#{frag}" if frag else "")
        return f"{up}latest/guide/index.html"
    return guide


SITE_PATH = "/kuicksilver/"   # where GitHub Pages serves the site: 404.html is shown at any depth, so its links start here


def not_found(out, entries, latest):
    """404.html, which GitHub Pages shows for an address the site does not have: where to go on, in the site's look."""
    guide = f"{SITE_PATH}latest/guide/index.html"
    body = ("<h1>Page not found</h1>\n<p>This address is not on the site. The page may have moved, or exist in another "
            "version of the documentation only.</p>\n<ul>"
            f'<li><a href="{guide}">The guide of the newest version</a></li>'
            f'<li><a href="{SITE_PATH}latest/api/index.html">Its API reference</a></li>'
            f'<li><a href="{SITE_PATH}index.html#versions">All versions</a></li>'
            f'<li><a href="{SITE_PATH}index.html">The start page</a></li></ul>\n'
            f'<p lang="ru">Такой страницы нет. <a href="{SITE_PATH}ru/index.html">На главную</a></p>\n'
            f'<p lang="zh-CN">找不到该页面。<a href="{SITE_PATH}zh/index.html">返回首页</a></p>\n')
    top = header(SITE_PATH, f"{SITE_PATH}latest/", None, switcher=switcher(out, entries, latest, base=SITE_PATH),
                 verify=os.path.isfile(os.path.join(out, latest, "verify", "index.html")),
                 start=os.path.isfile(os.path.join(out, latest, QUICKSTART)),
                 changelog=os.path.isfile(os.path.join(out, latest, CHANGELOG)),
                 search=os.path.isfile(os.path.join(out, latest, SEARCH_INDEX)))
    return document("Page not found - Kuicksilver", top, rows(body), head=NOINDEX, main_class="landing")


def landing(out):
    entries, latest = site_versions(out)
    refresh(out, entries)
    shutil.rmtree(os.path.join(out, "latest"), ignore_errors=True)
    tmp = os.path.join(out, ".latest.tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(os.path.join(out, latest), tmp)
    os.rename(tmp, os.path.join(out, "latest"))
    target = next(e for e in entries if e["dir"] == latest)
    esc = html.escape

    def has(d, rel):
        return os.path.isfile(os.path.join(out, d, rel))

    install_v = install_version(latest, entries)
    guide = site_guide(out, latest)

    def code(v):
        return f'<pre><code class="language-kotlin">{highlight(INSTALL.format(v=v), "kotlin")}</code></pre>\n'

    if target["kind"] in ("final", "prerelease"):
        if target["kind"] == "final":
            lead = f"<p>Kuicksilver {esc(latest)}, the newest release, is on Maven Central:</p>\n"
        elif latest == published():
            lead = f"<p>Kuicksilver {esc(latest)}, a prerelease, is on Maven Central.</p>\n"
        else:
            # a prerelease may be on GitHub only (docs/release.md): its release page says where it is published
            lead = (f"<p>Kuicksilver {esc(latest)} is a prerelease (no final release yet); where it is published, Maven "
                    f'Central or GitHub only, is on <a href="{REPO}/releases/tag/v{esc(latest)}">its release page</a>.</p>\n')
        install = lead + code(latest)
        newer = next((e for e in entries if e["kind"] == "prerelease" and version_key(e["dir"]) > version_key(latest)), None)
        if target["kind"] == "final" and newer:
            install += (f'<p>A newer prerelease, <a href="{newer["dir"]}/index.html">{esc(newer["dir"])}</a>, is there to '
                        "try with the same lines and its version.</p>\n")
    else:
        snap = target.get("version") or "X.Y.Z-SNAPSHOT"
        install = (f"<p>No release has its pages here yet. Kuicksilver {esc(install_v)} is on Maven Central:</p>\n{code(install_v)}"
                   f"<p>For the code of <code>main</code>, build it from a checkout "
                   f'(<a href="{guide("install", "building-from-a-checkout")}">Install: building from a checkout</a>, '
                   f'<a href="{guide("building", "")}">Building from source</a>), publish it with <code>./gradlew publishToMavenLocal</code>, '
                   f"add <code>mavenLocal()</code> to your repositories and depend on <code>{esc(snap)}</code>.</p>\n")
    install += (f'<p>Needs Kotlin 2.3 or newer, JVM 17 or newer and Ktor 3.6. <a href="{guide("install", "gradle")}">Complete Gradle '
                f'files</a> for the JVM, Android, iOS and Kotlin/Native, <a href="{guide("modules", "")}">what each module is</a>, '
                f'and <a href="{guide("samples", "")}">samples to run</a>.</p>\n')
    status = (f"<strong>Version {esc(install_v)} is experimental. Do not use it in production yet.</strong> The API can change "
              f'between 0.x releases (<a href="{guide("stability", "")}">what is stable</a>).')
    table = []
    for e in entries:
        d = e["dir"]
        docs = [f'<a href="{d}/guide/index.html">{LABELS["nav.guide"]}</a>', f'<a href="{d}/api/index.html">{LABELS["nav.api"]}</a>']
        if has(d, "verify/index.html"):
            docs.append(f'<a href="{d}/verify/index.html">{LABELS["nav.verify"]}</a>')
        status_cell = 'development build of <code>main</code>' if e["kind"] == "dev" else badges(e)
        table.append(f'<tr><th scope="row"><a href="{d}/index.html">{esc(d)}</a></th><td>{status_cell}</td>'
                     f'<td>{esc(e["date"]) or "–"}</td><td>{", ".join(docs)}</td></tr>')
    versions = ('<table><thead><tr><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Date</th>'
                f'<th scope="col">Documentation</th></tr></thead><tbody>{"".join(table)}</tbody></table>')
    with open(os.path.join(SOURCE_ROOT, HOME), encoding="utf-8") as f:
        body = re.sub(r"\A<!--.*?-->\s*", "", f.read(), count=1, flags=re.S)
    body = fill(body, guide, install_v)
    for key, text in (("@STATUS@", status), ("@INSTALL@", install), ("@VERSIONS@", versions)):
        body = body.replace(key, text)
    pages = landings()
    links = {"verify": has(latest, "verify/index.html"), "changelog": has(latest, CHANGELOG)}
    start = has(latest, QUICKSTART)   # the header's link and the page's own entry lead to the same quickstart
    head_html = header("", "latest/", None, **links, start=start and guide("quickstart", ""), switcher=switcher(out, entries, latest),
                       search=has(latest, SEARCH_INDEX), extra=lang_switch(pages, "en", ""))
    write(os.path.join(out, "index.html"), document("Kuicksilver: QUIC, HTTP/3 and HTTP/2 for Kotlin Multiplatform", head_html,
                                                    rows(body), main_class="landing"))
    for code, prefix, _, fragment in pages:
        if fragment is None:
            continue
        up = "../" * prefix.count("/")
        labels = labels_for(code)
        to = site_guide(out, latest, up)
        top = header(up, up + "latest/", None, labels=labels, **links, start=start and to("quickstart", ""),
                     switcher=switcher(out, entries, latest, labels=labels, base=up), search=has(latest, SEARCH_INDEX),
                     extra=lang_switch(pages, code, up))
        body = fill(fragment, to, install_v)
        write(os.path.join(out, prefix, "index.html"),
              document("Kuicksilver", top, rows(body), lang=code, labels=labels, main_class="landing"))
    for name in LLMS_FILES:
        if has(latest, name):   # the latest release's, their links to /latest/, which stays its address
            with open(os.path.join(out, latest, name), encoding="utf-8") as f:
                write(os.path.join(out, name), f.read().replace(f"{SITE}{latest}/", f"{SITE}latest/"))
        elif os.path.isfile(os.path.join(SOURCE_ROOT, name)):   # published before each version had its own
            with open(os.path.join(SOURCE_ROOT, name), encoding="utf-8") as f:   # main's text: the version of dev's pages
                write(os.path.join(out, name), write_versions(f.read(), install_version(DEV, entries), MD_FENCE))
    if has(".", "llms.txt") and has(".", "llms-small.txt"):   # a release from before llms-small.txt does not name it
        with open(os.path.join(out, "llms.txt"), encoding="utf-8") as f:
            text = f.read()
        if "llms-small.txt" not in text:
            write(os.path.join(out, "llms.txt"), re.sub(r"^- \[", f"- [Short reference]({SITE}llms-small.txt): dependencies, a first client "
                                                        "and server, the defaults and the limits in one short file: read this "
                                                        "first\n- [", text, count=1, flags=re.M))
    write(os.path.join(out, VERSIONS_JS), versions_js(entries, [e["dir"] for e in entries if os.path.isfile(os.path.join(out, e["dir"], "verify", "index.html"))]))
    write(os.path.join(out, "404.html"), not_found(out, entries, latest))
    write(os.path.join(out, ".nojekyll"), "")
    return latest


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.ids, self.loads, self.style = [], set(), [], False   # loads: (tag, url, refused whatever it is)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "name" in a:
            self.ids.add(a["name"])
        for key in ("href", "src"):
            if a.get(key) and tag in ("a", "link", "script", "img", "iframe"):
                self.links.append(a[key])
        # what the browser fetches by itself (not the alternate and canonical addresses of a page, which are only named)
        rels = set((a.get("rel") or "").lower().split())
        load = []
        if tag in ("script", "img", "iframe", "embed", "audio", "video", "source", "track", "frame") or \
                tag == "input" and (a.get("type") or "").strip().lower() == "image":
            load.append(a.get("src"))
        if tag == "object":
            load.append(a.get("data"))
        if tag == "video":
            load.append(a.get("poster"))
        if tag in ("a", "area"):
            load.extend((a.get("ping") or "").split())
        if tag == "link" and not rels <= {"alternate", "canonical"}:
            load.append(a.get("href"))
        if tag in ("image", "use", "feimage", "script"):   # SVG
            load.extend([a.get("href"), a.get("xlink:href")])
        if tag in ("img", "source"):
            load.extend(c.split()[0] for c in (a.get("srcset") or "").split(",") if c.split())
        if tag == "base" and "href" in a:
            self.loads.append((tag, "<base href> (every relative link of the page would follow it)", True))
        if a.get("style"):
            load.extend(css_urls(a["style"]))
        self.loads.extend((tag, u, False) for u in load if u)
        self.style = tag == "style"

    def handle_endtag(self, tag):
        if tag == "style":
            self.style = False

    def handle_data(self, data):
        if self.style:
            self.loads.extend(("style", u, False) for u in css_urls(data))


CSS_URL = re.compile(r"""url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]*))|@import\s+(?:"([^"]*)"|'([^']*)')""", re.I)


def css_urls(text):
    """The URLs a style sheet or style attribute loads: url(...) and @import "..."."""
    text = re.sub(r"\\([0-9a-fA-F]{1,6})\s?", lambda m: chr(int(m.group(1), 16)), text)   # CSS escapes, as a browser reads them
    return [next(g for g in m.groups() if g is not None) for m in CSS_URL.finditer(text)]


def foreign(url):
    """Whether a URL a page loads leaves the site: as a browser reads it (spaces and control characters trimmed, tab and
    line breaks dropped, backslashes as slashes), a scheme other than data:, or a network path (//host)."""
    u = re.sub(r"[\t\n\r]", "", url).strip(" \x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13"
                                             "\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f").replace("\\", "/")
    return u.startswith("//") or bool(SCHEME.match(u)) and not u.lower().startswith("data:")


def check(out, version=None, baseline=None, undocumented=None, sources=None):
    """Fails on a broken link of the site's own pages (landing, guide), links into the API reference included. Links
    inside the Dokka output come from the KDoc (a [name] that names a parameter or an internal member): they are listed,
    and with a baseline (tools/docs/api-baseline.properties) their number in OUT/<version>/api, the number of undocumented
    declarations are checked against it, and with the sources no @InternalKuicksilverApi declaration may have a page.
    A type Dokka could not resolve (ERROR CLASS) in an API page fails the check."""
    parsed, broken, api_broken = {}, [], []

    def parse(path):
        if path not in parsed:
            p = Links()
            p.feed(open(path, encoding="utf-8", errors="replace").read())
            parsed[path] = p
        return parsed[path]

    entries, latest = site_versions(out, required=False)
    latest = latest or DEV
    names = {e["dir"]: e["dir"] for e in entries} | {"latest": latest}
    install = {n: install_version(e, entries) for n, e in names.items()}
    for c in corrections():
        for path in sorted(glob.glob(os.path.join(glob.escape(os.path.join(out, c["version"])), c["page"]))):
            if c["find"] in open(path, encoding="utf-8", errors="replace").read():
                broken.append((os.path.relpath(path, out).replace(os.sep, "/"), "a correction of corrections.json is not applied (site.py index)"))
    for d, _, files in os.walk(out):
        for f in sorted(files):
            if not f.endswith(".html"):
                continue
            path = os.path.join(d, f)
            rel = os.path.relpath(path, out).replace(os.sep, "/")
            into = api_broken if "/api/" in "/" + rel else broken
            if into is api_broken and "ERROR CLASS" in open(path, encoding="utf-8", errors="replace").read():
                broken.append((rel, "a type Dokka could not resolve (ERROR CLASS): its source set lacks a classpath"))
            if into is broken:
                # no page of ours makes a request to another site (privacy: the reader's address goes nowhere else)
                for tag, url, always in parse(path).loads:
                    if always:
                        broken.append((rel, f"<{tag}>: {url}"))
                    elif foreign(url):
                        broken.append((rel, f"<{tag}> loads {url!r} from another site"))
                top = rel.split("/", 1)[0]
                name = names.get(top, latest)   # the landing pages are of the newest version
                problems = [] if re.search(rf"/guide/{HISTORY}[^/]*$", rel) else version_problems(open(path, encoding="utf-8", errors="replace").read(), name, install.get(top, install["latest"]))
                broken.extend((rel, p) for p in problems)
            for url in parse(path).links:
                if SCHEME.match(url) or url.startswith("//"):
                    continue
                target, _, frag = url.partition("#")
                target = unquote(target.partition("?")[0])
                base, target = (out, target[len(SITE_PATH):] or ".") if target.startswith(SITE_PATH) else (d, target)
                dest = path if not target else os.path.normpath(os.path.join(base, target))
                if os.path.isdir(dest):
                    dest = os.path.join(dest, "index.html")
                if not os.path.isfile(dest):
                    into.append((rel, url))
                elif frag and "/guide/" in dest.replace(os.sep, "/") and dest.endswith(".html") and frag not in parse(dest).ids:
                    into.append((rel, f"{url} (no anchor #{frag})"))
    # the Markdown copies of the guide's pages and the llms files: every link into the site leads somewhere (an anchor: one
    # of the page beside the copy), and their install lines name the version the pages do
    copies = 0
    for d, dirs, files in os.walk(out):
        dirs[:] = [x for x in dirs if x != "api"]
        for f in sorted(files):
            if not (f in LLMS_FILES or f.endswith(".md") and os.path.basename(d) == "guide"):
                continue
            copies += 1
            path = os.path.join(d, f)
            rel = os.path.relpath(path, out).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            urls = []
            outside_code(text, lambda s: urls.extend(m.group(2) for m in MD_LINK.finditer(s)) or s, spans=True)
            for url in urls:
                target, _, frag = url.partition("#")
                away = re.match(rf"{re.escape(REPO)}/blob/[^/]+/docs/guide/([a-z0-9-]+)\.md$", target)
                guide_dir = d if f.endswith(".md") else os.path.join(d, "guide")
                if away and d != out and os.path.isfile(os.path.join(guide_dir, away.group(1) + ".md")):
                    broken.append((rel, f"{url}: this version has the page"))
                if target.startswith(SITE):
                    dest = os.path.join(out, unquote(target[len(SITE):]))
                elif SCHEME.match(url) or not target:
                    dest = path if not target and f.endswith(".md") else None
                else:
                    dest = os.path.normpath(os.path.join(d, unquote(target)))
                if dest is None:
                    continue
                if os.path.isdir(dest):
                    dest = os.path.join(dest, "index.html")
                if not os.path.isfile(dest):
                    broken.append((rel, url))
                elif frag and dest.endswith(".md") and frag not in parse(dest[:-3] + ".html").ids:
                    broken.append((rel, f"{url} (no anchor #{frag})"))
            top = rel.split("/", 1)[0]
            if d == out and not os.path.isfile(os.path.join(out, latest, f)):   # main's text: the version of dev's pages
                top = DEV
                install.setdefault(DEV, install_version(DEV, entries))
            if not f.startswith(HISTORY):
                broken.extend((rel, p) for p in version_problems(text, names.get(top, latest), install.get(top, install["latest"]), MD_FENCE))
    for rel, url in broken:
        print(f"broken link: {rel}: {url}")
    for rel, url in sorted(set(api_broken)):
        print(f"api reference (KDoc): broken link {rel}: {url}", file=sys.stderr)
    print(f"site.py check: {len(parsed)} pages and {copies} Markdown and llms files, {len(broken)} broken links ({len(api_broken)} inside the API reference)",
          file=sys.stderr)
    failed = bool(broken)
    if baseline:
        failed |= ratchet(out, version, baseline, undocumented, api_broken, sources)
    return 1 if failed else 0


def dokka_name(name):
    """Dokka's file name of a class page: NullCryptoProvider -> -null-crypto-provider."""
    return re.sub(r"[A-Z]", lambda m: "-" + m.group(0).lower(), name)


ANNOTATION = re.compile(r"@(?:[\w.]+:)?([\w.]+)(?:\((?:[^()]|\([^()]*\))*\))?")
DECLARATION = re.compile(
    r"^(?P<mods>(?:(?:public|internal|private|protected|expect|actual|sealed|data|abstract|open|"
    r"enum|annotation|inline|value|const|operator|infix|suspend|fun(?= interface))\s+)*)"
    r"(?:class|object|interface|fun|val|var|typealias)\s+(?:<[^>]*>\s*)?(?:[\w.<>?, ]+?\.)?(?P<name>`?\w+`?)"
)


def internal_names(sources, modules):
    """(module, package, name) of the top-level declarations annotated @InternalKuicksilverApi in the main sources of the
    documented modules, but for names a public top-level declaration of the same package also has (one page for both)."""
    internal, public = set(), set()
    for module in modules:
        src = os.path.join(sources, module, "src")
        if not os.path.isdir(src):
            continue
        for main in sorted(d for d in os.listdir(src) if d.endswith("Main")):
            for d, _, files in os.walk(os.path.join(src, main)):
                for f in sorted(files):
                    if not f.endswith(".kt"):
                        continue
                    package, pending = "", False
                    for line in open(os.path.join(d, f), encoding="utf-8"):
                        if line.startswith("package "):
                            package = line.split()[1]
                            continue
                        if not line.strip() or line[0].isspace() or line.startswith(("//", "/*", " *", "*/", "import ")):
                            continue
                        # leading annotations, on their own lines or before the declaration
                        rest = line.rstrip()
                        while rest.startswith("@"):
                            m = ANNOTATION.match(rest)
                            pending |= m.group(1) == "InternalKuicksilverApi"
                            rest = rest[m.end():].lstrip()
                        if not rest:
                            continue
                        m = DECLARATION.match(rest)
                        if m and not re.search(r"\b(private|internal)\b", m.group("mods")):
                            (internal if pending else public).add((module, package, m.group("name").strip("`")))
                        pending = False
    return {x for x in internal if x not in public}


def limit(limits, key, baseline):
    if key not in limits:
        sys.exit(f"site.py: {baseline} has no '{key}=' line")
    try:
        return int(limits[key])
    except ValueError:
        sys.exit(f"site.py: {baseline}: '{key}={limits[key]}' is not a number")


def ratchet(out, version, baseline, undocumented, api_broken, sources):
    limits = {}
    for line in open(baseline, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            limits[key.strip()] = value.strip()
    prefix = f"{version}/api/"
    counts = {"api-broken-links": len({b for b in api_broken if b[0].startswith(prefix)})}
    if undocumented is not None:
        counts["undocumented"] = len({x for x in open(undocumented, encoding="utf-8").read().split("\n") if x.strip()})
    failed = False
    for key, count in counts.items():
        allowed = limit(limits, key, baseline)
        if count > allowed:
            print(f"ratchet: {key} is {count}, above the baseline {allowed} ({baseline})")
            failed = True
        elif count < allowed:
            # the baseline follows every fix down in the same change, so it never leaves room for a new gap
            print(f"ratchet: {key} is {count}, below the baseline {allowed}: lower it to {count} in {baseline}")
            failed = True
        else:
            print(f"ratchet: {key} is {count} (baseline {allowed})", file=sys.stderr)
        if key == "undocumented" and count == 0 and allowed > 0:
            print("ratchet: no undocumented declaration was parsed: did Dokka run with -Pkuicksilver.docs.reportUndocumented?")
            failed = True
    api = os.path.join(out, version, "api")
    if sources:
        modules = sorted(d for d in os.listdir(api) if os.path.isdir(os.path.join(api, d)) and d.startswith("kuicksilver-"))
        names = internal_names(sources, modules)
        if not names:
            print(f"ratchet: no @InternalKuicksilverApi declaration found under {sources}")
            failed = True
        for module, package, name in sorted(names):
            page = os.path.join(api, module, package, dokka_name(name))
            if os.path.exists(page) or os.path.exists(page + ".html"):
                print(f"ratchet: {package}.{name} is @InternalKuicksilverApi but has a page: {os.path.relpath(page, out)}")
                failed = True
        print(f"ratchet: {len(names)} @InternalKuicksilverApi declarations, none with a page" if not failed else "", file=sys.stderr)
    return failed


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.add_argument("--ref", required=True)
    b.add_argument("--api", required=True)
    b.add_argument("--guide", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--dir", help=f"the directory under OUT (default: the version); '{DEV}' for a development snapshot")
    b.add_argument("--snapshot", help="the commit of a development snapshot (with --dir dev)")
    b.add_argument("--snapshot-date", default="", help="its commit date")
    b.add_argument("--date", default="", help="a release's date, its tag's (version.json, shown on the landing page)")
    b.add_argument("--rfc", default=os.path.join(SOURCE_ROOT, "docs", "spec", "rfc-compliance.json"),
                   help="the RFC compliance data (tools/docs/rfc_blocks.py); default: this checkout's")
    b.add_argument("--borrowed-nav", action="store_true",
                   help=f"DIR/{NAV} is a later commit's: leave out the pages this guide does not have")
    sub.add_parser("index").add_argument("out")
    c = sub.add_parser("check")
    c.add_argument("out")
    c.add_argument("--version", help="the version whose API reference the baseline applies to")
    c.add_argument("--baseline", help="tools/docs/api-baseline.properties")
    c.add_argument("--undocumented", help="one undocumented declaration per line (tools/docs/site.sh)")
    c.add_argument("--sources", help="the repository: its @InternalKuicksilverApi declarations must have no API page")
    args = ap.parse_args()
    if args.cmd == "check":
        if args.baseline and not args.version:
            sys.exit("site.py: check --baseline needs --version")
        return check(args.out, args.version, args.baseline, args.undocumented, args.sources)
    if args.cmd == "index":
        print(f"site.py: latest is {landing(args.out)}", file=sys.stderr)
        return 0
    if not VERSION.match(args.version):
        sys.exit(f"site.py: '{args.version}' is not a version (X.Y.Z, X.Y.Z-alphaN, -betaN, -rcN or -SNAPSHOT)")
    name = args.dir or args.version
    if (name == DEV) != bool(args.snapshot):
        sys.exit(f"site.py: --dir {DEV} and --snapshot go together")
    if name != DEV and name != args.version:
        sys.exit(f"site.py: --dir is the version or {DEV}")
    if args.snapshot and not re.fullmatch(r"[0-9a-f]{40}", args.snapshot):
        sys.exit(f"site.py: --snapshot '{args.snapshot}' is not a full commit SHA")
    target = os.path.join(args.out, name)
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(args.api, os.path.join(target, "api"))
    banner = snapshot_banner(args.snapshot, args.snapshot_date)
    styled = ""
    if banner:
        # the same notice at the top of every API page (Dokka's own layout below it)
        # (Dokka pages sit at every depth: no relative link to the landing page there)
        styled = snapshot_banner(args.snapshot, args.snapshot_date, landing="")   # its look: API_STYLE
    api_root = os.path.join(target, "api")
    for d, _, files in os.walk(api_root):
        for f in files:
            if f.endswith(".html"):
                p = os.path.join(d, f)
                text = open(p, encoding="utf-8", errors="replace").read()
                new = text
                if styled:
                    new = re.sub(r"(<body[^>]*>)", lambda m: m.group(1) + styled, new, count=1)
                    if re.search(r"<head(?:\s[^>]*)?>", new):   # <head>, never <header>
                        new = re.sub(r"(<head(?:\s[^>]*)?>)", lambda m: m.group(1) + NOINDEX, new, count=1)
                    else:   # a page without a head: one with the tag before the body
                        new = re.sub(r"(<body[^>]*>)", lambda m: "<head>" + NOINDEX + "</head>" + m.group(1), new, count=1)
                if new != text:
                    write(p, new)
    if banner:
        write(os.path.join(target, "snapshot.json"), json.dumps({"sha": args.snapshot, "date": args.snapshot_date,
                                                                 "version": args.version}) + "\n")
    else:
        write(os.path.join(target, "version.json"), json.dumps({"version": args.version, "date": args.date}) + "\n")
    render_guide(args.guide, os.path.join(target, "guide"), args.version, args.ref, banner, rfc=args.rfc,
                 borrowed_nav=args.borrowed_nav)
    render_rfc(args.rfc, os.path.join(target, "rfc"), args.version, args.ref, os.path.join(target, "guide"), banner)
    latest = landing(args.out)
    print(f"site.py: {target} built; latest is {latest}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
