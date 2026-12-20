#!/usr/bin/env bash
# Builds the GitHub Pages site into ./_site.
#   - site/index.html and site/assets are copied as they are
#   - Markdown files from the repository are converted to HTML with pandoc
# Requires: pandoc >= 3.0
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=_site
rm -rf "$OUT"
mkdir -p "$OUT/docs" "$OUT/assets"
cp -R site/assets/. "$OUT/assets/"
cp site/index.html "$OUT/index.html"
cp docs/openapi.yaml "$OUT/docs/openapi.yaml"
touch "$OUT/.nojekyll"

# path | page name | sidebar title | sidebar group
PAGES=(
  "docs/INSTALL.md|INSTALL|Installation|Guides"
  "docs/DEPLOY.md|DEPLOY|Deployments|Guides"
  "docs/OPERATIONS.md|OPERATIONS|Operations|Guides"
  "docs/CLI.md|CLI|Command line|Guides"
  "docs/MONITORING.md|MONITORING|Monitoring|Guides"
  "docs/ARCHITECTURE.md|ARCHITECTURE|Architecture|Reference"
  "docs/THREAT_MODEL.md|THREAT_MODEL|Threat model|Reference"
  "docs/DATA_MODEL.md|DATA_MODEL|Data model|Reference"
  "docs/API_OUTLINE.md|API_OUTLINE|API reference|Reference"
  "SECURITY.md|SECURITY|Security policy|Project"
  "CONTRIBUTING.md|CONTRIBUTING|Contributing|Project"
  "CHANGELOG.md|CHANGELOG|Changelog|Project"
  "PRIVACY.md|PRIVACY|Privacy|Project"
)

nav_html() { # $1 = current page name
  local group="" entry path name title g
  for entry in "${PAGES[@]}"; do
    IFS='|' read -r path name title g <<<"$entry"
    if [[ "$g" != "$group" ]]; then
      [[ -n "$group" ]] && echo "      </ul>"
      echo "      <h2>$g</h2>"
      echo "      <ul>"
      group="$g"
    fi
    if [[ "$name" == "$1" ]]; then
      echo "        <li><a href=\"$name.html\" aria-current=\"page\">$title</a></li>"
    else
      echo "        <li><a href=\"$name.html\">$title</a></li>"
    fi
  done
  echo "      </ul>"
  echo "      <h2>Specification</h2>"
  echo "      <ul><li><a href=\"openapi.yaml\">OpenAPI (YAML)</a></li></ul>"
}

render() { # $1 = markdown file, $2 = output name, $3 = page title, remaining = extra pandoc args
  local src="$1" name="$2" title="$3"; shift 3
  pandoc "$src" -f gfm -t html5 \
    --template site/template.html \
    --lua-filter site/links.lua \
    -M pagetitle="$title" \
    -V nav="$(nav_html "$name")" \
    "$@" \
    -o "$OUT/docs/$name.html"
}

for entry in "${PAGES[@]}"; do
  IFS='|' read -r path name title g <<<"$entry"
  [[ -f "$path" ]] || { echo "missing $path" >&2; exit 1; }
  # CHANGELOG is long and has repeated headings; a table of contents is useful elsewhere.
  toc=(--toc --toc-depth=2)
  [[ "$name" == "CHANGELOG" ]] && toc=()
  render "$path" "$name" "$title" -V source="$path" "${toc[@]}"
  echo "built docs/$name.html"
done

# Docs landing page.
cat > "$OUT/.index.md" <<'MD'
# Documentation

Guides for installing, running and operating GoPilot, plus the design documents behind it.

## Guides

- [Installation](INSTALL.md): install the Master, first run, upgrades.
- [Deployments](DEPLOY.md): projects, releases, health checks and rollback.
- [Operations](OPERATIONS.md): signing-key rotation, per-user access and API tokens.
- [Command line](CLI.md): the `gopilot` CLI.
- [Monitoring](MONITORING.md): metrics, alerts and notification channels.

## Reference

- [Architecture](ARCHITECTURE.md): how the Master, Agents and CLI fit together.
- [Threat model](THREAT_MODEL.md): what GoPilot protects, from whom, and the known limits.
- [Data model](DATA_MODEL.md): database tables and migrations.
- [API reference](API_OUTLINE.md): endpoints and role requirements.
- [OpenAPI specification](openapi.yaml): machine-readable API description.

## Project

- [Security policy](SECURITY.md): how to report a vulnerability.
- [Contributing](CONTRIBUTING.md): development setup and guidelines.
- [Changelog](CHANGELOG.md): what changed in each release.
MD
render "$OUT/.index.md" index "Documentation" -V isindex=true
rm "$OUT/.index.md"
echo "built docs/index.html"
echo "Site ready in $OUT/"
