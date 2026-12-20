-- Rewrites relative links in the Markdown sources so they work on the site:
--   other .md files  -> the generated .html page (all pages are in /docs/)
--   openapi.yaml     -> the copy published beside the pages
--   anything else    -> the file or folder in the GitHub repository
local REPO = "https://github.com/mhmhthegreat/gopilot/blob/main/"

function Link(el)
  local t = el.target
  if t:match("^%a[%w+.-]*:") or t:match("^#") or t == "" then
    return nil -- absolute URL, mailto:, or in-page anchor
  end
  local path, frag = t:match("^([^#]*)(#?.*)$")
  local md = path:match("([^/]+)%.md$")
  if md then
    el.target = md .. ".html" .. frag
    return el
  end
  if path:match("openapi%.yaml$") then
    el.target = "openapi.yaml" .. frag
    return el
  end
  path = path:gsub("^%./", ""):gsub("^%.%./", "")
  el.target = REPO .. path .. frag
  return el
end
