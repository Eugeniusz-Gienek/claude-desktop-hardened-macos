#!/usr/bin/env bash
# Renders docs/hardened-macos.md into docs/hardened.html, the page that
# "About Hardened Mode" opens. Needs pandoc. Run it after editing the Markdown
# file and commit both files (the build copies the HTML into the app).
set -euo pipefail
cd "$(dirname "$0")/.."
command -v pandoc >/dev/null || { echo "pandoc is required" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
cat >"${work}/style.html" <<'HTML'
<style>
:root { color-scheme: light dark; --fg: #1f1f1f; --bg: #fbfaf7; --muted: #5f5f5f;
  --rule: #ddd8cf; --accent: #2b8a5b; --code: #f0ede6; }
@media (prefers-color-scheme: dark) {
  :root { --fg: #e8e6e1; --bg: #1c1b19; --muted: #a8a49c; --rule: #3a3833;
    --accent: #5cc98d; --code: #2a2926; } }
html { background: var(--bg); color: var(--fg); }
body { font: 16px/1.6 -apple-system, system-ui, "Segoe UI", Roboto, sans-serif;
  max-width: 50rem; margin: 2.5rem auto; padding: 0 1.25rem; }
h1.title { font-size: 2rem; margin-bottom: 0.25rem; }
header p.subtitle { color: var(--muted); margin-top: 0; }
h1 { font-size: 1.35rem; margin-top: 2.5rem; padding-bottom: 0.3rem; border-bottom: 1px solid var(--rule); }
a { color: var(--accent); }
nav#TOC { border: 1px solid var(--rule); border-radius: 8px; padding: 0.75rem 1.25rem; margin: 1.5rem 0 2rem; }
nav#TOC ul { columns: 2; margin: 0; padding-left: 1.1rem; }
dt { font-weight: 600; margin-top: 0.9rem; }
dd { margin-left: 1.5rem; }
code, pre { font-family: ui-monospace, Menlo, monospace; font-size: 0.92em; background: var(--code); border-radius: 4px; }
code { padding: 0.05rem 0.3rem; }
pre { padding: 0.75rem 1rem; overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 0.93rem; margin: 1rem 0; }
th, td { border: 1px solid var(--rule); padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }
th { background: var(--code); }
</style>
HTML
pandoc -s -f markdown -t html5 --toc --toc-depth=1 \
	-M title="Claude Hardened" \
	-M subtitle="How the official Claude app is confined on this Mac" \
	-M lang=en -M pagetitle="Claude Hardened - hardened mode on macOS" \
	-H "${work}/style.html" -o docs/hardened.html docs/hardened-macos.md
echo "written docs/hardened.html"
