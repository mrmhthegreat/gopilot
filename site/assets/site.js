// Small enhancements. The page works without JavaScript.
(function () {
  var REPO = "mrmhthegreat/gopilot";

  // Copy button for the install commands.
  var btn = document.getElementById("copy");
  var cmd = document.getElementById("cmd");
  if (btn && cmd && navigator.clipboard) {
    btn.addEventListener("click", function () {
      var text = cmd.textContent.split("\n").filter(function (l) { return l && l[0] !== "#"; }).join("\n");
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = "Copy"; }, 1800);
      });
    });
  } else if (btn) {
    btn.hidden = true;
  }

  // Show the latest release without rebuilding the site on every release.
  var out = document.getElementById("version");
  if (out && window.fetch) {
    fetch("https://api.github.com/repos/" + REPO + "/releases/latest", { headers: { Accept: "application/vnd.github+json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (rel) {
        if (!rel || !rel.tag_name) return;
        var a = document.createElement("a");
        a.href = rel.html_url;
        a.textContent = rel.tag_name;
        out.textContent = "Latest release: ";
        out.appendChild(a);
      })
      .catch(function () {});
  }
})();
