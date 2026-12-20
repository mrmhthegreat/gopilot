// GoPilot - Application JavaScript
// Common helpers for API calls, delegated actions, escaping, toasts,
// modal confirmations, sidebar toggle, i18n stub, and HTMX integration.
//
// Fixes applied (see audit report):
//   - F8:  no inline onclick handlers anywhere — every button uses
//          data-action="..." and is dispatched by the delegated click
//          listener at the bottom of this file.
//   - F13: GoPilot.esc() escapes &<>"' before any API field is injected
//          into innerHTML. Every list renderer uses it.
//   - F19: GoPilot.toast() renders a top-right auto-dismissing stack
//          instead of the old banner() that wiped #result.
//   - F28: GoPilot.alert() / GoPilot.confirm() / GoPilot.prompt() render
//          styled modal dialogs (no native alert/confirm/prompt, which
//          CSP also blocks for inline scripts on some browsers).
//   - F20-F22: removed Alpine.$data / __x.$data hacks; forms use a
//          tiny vanilla state object via GoPilot.formState().

(function () {
  'use strict';

  var GoPilot = (window.GoPilot = {});

  // --- CSRF token helper ---
  GoPilot.csrfToken =
    document.querySelector('meta[name="csrf-token"]')?.content || '';

  // --- Escaping (F13) ---
  // Escapes &, <, >, ", ' for safe insertion into innerHTML / attribute values.
  // Returns '' for null/undefined so ${s.name} never renders the string "null".
  GoPilot.esc = function (str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };

  // --- API call helper (with 401 -> refresh -> retry) ---
  // The access-token cookie lives 15 minutes; the old wrapper ignored 401s,
  // so after 15 minutes every page silently broke. Now a 401 triggers ONE
  // refresh-token round trip and retries the original request; if the
  // refresh also fails we redirect to the login page with ?expired=1.
  // The X-CSRF-Token response header is captured on every call so the CSRF
  // token rotates together with the session.
  var AUTH_PATHS = ['/api/auth/login', '/api/auth/refresh', '/api/auth/logout', '/api/auth/2fa/verify'];

  GoPilot.redirectToLogin = function (reason) {
    var url = '/?expired=1';
    if (reason) url += '&reason=' + encodeURIComponent(reason);
    window.location.href = url;
  };

  GoPilot.api = async function (method, url, body) {
    var opts = {
      method: method,
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': GoPilot.csrfToken,
      },
      credentials: 'same-origin',
    };
    if (body !== undefined && body !== null) opts.body = JSON.stringify(body);
    try {
      var resp = await fetch(url, opts);
      // Capture the (possibly rotated) CSRF token.
      var ct = resp.headers.get('X-CSRF-Token');
      if (ct) GoPilot.csrfToken = ct;
      if (resp.status === 401 && AUTH_PATHS.indexOf(url) < 0) {
        // Try one refresh; retry the original request on success.
        var refreshed = await fetch('/api/auth/refresh', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
        });
        if (refreshed.ok) {
          var newCsrf = refreshed.headers.get('X-CSRF-Token');
          if (newCsrf) GoPilot.csrfToken = newCsrf;
          opts.headers['X-CSRF-Token'] = GoPilot.csrfToken;
          resp = await fetch(url, opts);
          var ct2 = resp.headers.get('X-CSRF-Token');
          if (ct2) GoPilot.csrfToken = ct2;
        } else {
          GoPilot.redirectToLogin('session');
          return { status: 401, data: { error: { message: 'session expired' } }, ok: false };
        }
      }
      var data = await resp.json().catch(function () {
        return {};
      });
      return { status: resp.status, data: data, ok: resp.ok };
    } catch (e) {
      return { status: 0, data: { error: { message: 'network error' } }, ok: false };
    }
  };

  // --- Backwards-compat banner() (still used by a few legacy forms) ---
  // Renders into #result or the given targetId. Toasts (below) are preferred.
  GoPilot.banner = function (type, msg, targetId) {
    var el = document.getElementById(targetId || 'result');
    if (el)
      el.innerHTML =
        '<div class="banner banner-' +
        GoPilot.esc(type) +
        '">' +
        GoPilot.esc(msg) +
        '</div>';
    // Also fire a toast for visibility.
    GoPilot.toast(type, msg);
  };

  // --- Toast queue (F19) ---
  // Renders a top-right stack with auto-dismiss.
  GoPilot.toast = function (type, message, ms) {
    ensureToastContainer();
    var el = document.createElement('div');
    el.className = 'toast toast-' + GoPilot.esc(type);
    el.setAttribute('role', 'status');
    el.textContent = message;
    toastContainer.appendChild(el);
    // Force layout transition.
    requestAnimationFrame(function () {
      el.classList.add('show');
    });
    var ttl = ms || 4000;
    setTimeout(function () {
      el.classList.remove('show');
      setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 250);
    }, ttl);
  };

  var toastContainer = null;
  function ensureToastContainer() {
    if (toastContainer && document.body.contains(toastContainer)) return;
    toastContainer = document.createElement('div');
    toastContainer.id = 'toast-container';
    toastContainer.setAttribute('aria-live', 'polite');
    document.body.appendChild(toastContainer);
  }

  // --- Modal helpers ---
  // openModal focuses the first control AND traps Tab inside the dialog;
  // closeModal restores focus to the element that opened it (a11y).
  GoPilot.openModal = function (id) {
    var el = document.getElementById(id);
    if (!el) return;
    el.__prevFocus = document.activeElement;
    el.classList.add('open');
    trapFocus(el);
    var f = el.querySelector('input,select,textarea,button');
    if (f) setTimeout(function () { f.focus(); }, 50);
  };
  GoPilot.closeModal = function (id) {
    var el = document.getElementById(id);
    if (!el) return;
    el.classList.remove('open');
    untrapFocus(el);
    if (el.__prevFocus && el.__prevFocus.focus) {
      try { el.__prevFocus.focus(); } catch (e) { /* detached */ }
    }
  };

  // Focus trap: keeps Tab/Shift+Tab cycling INSIDE the given dialog.
  var FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';
  function trapFocus(container) {
    if (!container.__trapFn) {
      container.__trapFn = function (e) {
        if (e.key !== 'Tab') return;
        var items = Array.prototype.filter.call(
          container.querySelectorAll(FOCUSABLE),
          function (n) { return n.offsetParent !== null; }
        );
        if (!items.length) return;
        var first = items[0];
        var last = items[items.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault(); last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault(); first.focus();
        }
      };
      container.addEventListener('keydown', container.__trapFn);
    }
  }
  function untrapFocus(container) {
    if (container.__trapFn) {
      container.removeEventListener('keydown', container.__trapFn);
    }
  }

  // --- Styled alert/confirm/prompt (F28) ---
  // Renders a modal instead of the native dialog. Returns a Promise.
  GoPilot.alert = function (message, title) {
    return new Promise(function (resolve) {
      var overlay = buildModal(title || 'Notice', '<p>' + GoPilot.esc(message) + '</p>');
      var actions = overlay.querySelector('.modal-actions');
      var ok = document.createElement('button');
      ok.className = 'btn btn-primary';
      ok.textContent = 'OK';
      ok.setAttribute('data-action', 'noop');
      ok.addEventListener('click', function () {
        document.body.removeChild(overlay);
        resolve(true);
      });
      actions.appendChild(ok);
      document.body.appendChild(overlay);
      overlay.classList.add('open');
      setTimeout(function () { ok.focus(); }, 50);
    });
  };

  // GoPilot.confirm(message, onConfirm?) -> Promise<boolean>
  // If onConfirm is passed, it's called when the user confirms.
  GoPilot.confirm = function (message, onConfirm, opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var body = '<p>' + GoPilot.esc(message) + '</p>';
      if (opts.confirmHint) {
        body += '<p class="text-muted text-sm">' + GoPilot.esc(opts.confirmHint) + '</p>';
      }
      if (opts.requireTextToMatch) {
        body +=
          '<label for="gp-confirm-input">Type <strong>' +
          GoPilot.esc(opts.requireTextToMatch) +
          '</strong> to confirm</label>' +
          '<input id="gp-confirm-input" autocomplete="off">';
      }
      var overlay = buildModal(opts.title || 'Confirm', body);
      var actions = overlay.querySelector('.modal-actions');
      var cancel = document.createElement('button');
      cancel.className = 'btn btn-secondary';
      cancel.textContent = opts.cancelLabel || 'Cancel';
      cancel.setAttribute('data-action', 'noop');
      var ok = document.createElement('button');
      ok.className = 'btn btn-' + (opts.danger ? 'danger' : 'primary');
      ok.textContent = opts.okLabel || 'Confirm';
      cancel.addEventListener('click', function () {
        document.body.removeChild(overlay);
        resolve(false);
      });
      ok.addEventListener('click', function () {
        if (opts.requireTextToMatch) {
          var inp = overlay.querySelector('#gp-confirm-input');
          if (inp.value !== opts.requireTextToMatch) {
            GoPilot.toast('error', 'Confirmation does not match.');
            return;
          }
        }
        document.body.removeChild(overlay);
        if (typeof onConfirm === 'function') {
          try { onConfirm(); } catch (e) { console.error(e); }
        }
        resolve(true);
      });
      actions.appendChild(cancel);
      actions.appendChild(ok);
      document.body.appendChild(overlay);
      overlay.classList.add('open');
      var f = overlay.querySelector('input,button');
      if (f) setTimeout(function () { f.focus(); }, 50);
    });
  };

  // GoPilot.prompt(message, defaultValue?) -> Promise<string|null>
  GoPilot.prompt = function (message, defaultValue, opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var inputId = 'gp-prompt-input';
      var body =
        '<p>' + GoPilot.esc(message) + '</p>' +
        '<input id="' + inputId + '" autocomplete="off" inputmode="' +
        GoPilot.esc(opts.inputmode || 'text') + '">';
      var overlay = buildModal(opts.title || 'Input required', body);
      var actions = overlay.querySelector('.modal-actions');
      var cancel = document.createElement('button');
      cancel.className = 'btn btn-secondary';
      cancel.textContent = 'Cancel';
      cancel.setAttribute('data-action', 'noop');
      var ok = document.createElement('button');
      ok.className = 'btn btn-primary';
      ok.textContent = 'OK';
      cancel.addEventListener('click', function () {
        document.body.removeChild(overlay);
        resolve(null);
      });
      ok.addEventListener('click', function () {
        var v = overlay.querySelector('#' + inputId).value;
        document.body.removeChild(overlay);
        resolve(v);
      });
      var inp = overlay.querySelector('#' + inputId);
      if (defaultValue !== undefined) inp.value = defaultValue;
      inp.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') { e.preventDefault(); ok.click(); }
      });
      actions.appendChild(cancel);
      actions.appendChild(ok);
      document.body.appendChild(overlay);
      overlay.classList.add('open');
      setTimeout(function () { inp.focus(); }, 50);
    });
  };

  // buildModal dialogs also trap focus and close cleanly on Escape.
  function buildModal(title, bodyHTML) {
    var overlay = document.createElement('div');
    overlay.className = 'modal-overlay open';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.innerHTML =
      '<div class="modal">' +
      '<div class="modal-title" id="gp-modal-title">' + GoPilot.esc(title) + '</div>' +
      '<div class="modal-body">' + bodyHTML + '</div>' +
      '<div class="modal-actions"></div>' +
      '</div>';
    overlay.setAttribute('aria-labelledby', 'gp-modal-title');
    trapFocus(overlay);
    overlay.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
      }
    });
    // Click outside the inner modal dismisses.
    overlay.addEventListener('click', function (e) {
      if (e.target === overlay) overlay.classList.remove('open');
      if (e.target === overlay && !overlay.dataset.persistent) {
        setTimeout(function () {
          if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
        }, 200);
      }
    });
    return overlay;
  }

  // --- Form state helper (replaces Alpine.$data hacks, F20-F22) ---
  // Returns a reactive-ish plain object: the form's submit handler can
  // mutate it and call GoPilot.syncForm(form) to apply disabled states.
  GoPilot.formState = function (initial) {
    return Object.assign({ loading: false }, initial || {});
  };
  GoPilot.setLoading = function (btn, loading) {
    if (!btn) return;
    btn.disabled = !!loading;
    if (loading) {
      btn.dataset.origText = btn.textContent;
      btn.textContent = 'Working...';
    } else if (btn.dataset.origText) {
      btn.textContent = btn.dataset.origText;
    }
  };

  // --- Status dot helper (escapes label) ---
  GoPilot.statusDot = function (status) {
    var map = {
      online: 'green',
      offline: 'red',
      enrolling: 'yellow',
      creating: 'yellow',
      error: 'red',
    };
    var color = map[status] || 'gray';
    return (
      '<span class="dot dot-' +
      color +
      '" aria-label="' +
      GoPilot.esc(status || 'unknown') +
      '"></span>'
    );
  };

  // --- Format bytes ---
  GoPilot.formatBytes = function (bytes) {
    if (!bytes) return '0 B';
    var units = ['B', 'KB', 'MB', 'GB', 'TB'];
    var i = Math.floor(Math.log(bytes) / Math.log(1024));
    return (bytes / Math.pow(1024, i)).toFixed(1) + ' ' + units[i];
  };

  // --- Format relative time ---
  GoPilot.timeAgo = function (dateStr) {
    if (!dateStr) return '-';
    var date = new Date(dateStr);
    var sec = Math.floor((Date.now() - date.getTime()) / 1000);
    if (sec < 0) return 'just now';
    if (sec < 60) return sec + 's ago';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ago';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ago';
    return Math.floor(sec / 86400) + 'd ago';
  };

  // --- Skeleton loader helper ---
  // Replaces "Loading..." text with shimmering skeleton rows.
  GoPilot.skeletonRows = function (count, cols) {
    var rows = '';
    for (var i = 0; i < (count || 3); i++) {
      var cells = '';
      for (var c = 0; c < (cols || 4); c++) {
        cells += '<td><div class="skeleton"></div></td>';
      }
      rows += '<tr>' + cells + '</tr>';
    }
    return rows;
  };

  // --- Shared table renderer ---
  // GoPilot.renderTable(target, columns, rows, opts)
  //   target:  element or id of the container (<div>) to fill
  //   columns: [{ label: 'Name', render: fn(row) -> string(html) }] (render
  //            output is NOT escaped — escape with GoPilot.esc yourself)
  //   rows:    array of row objects
  //   opts:    { caption, empty, emptyColSpan, tableId }
  // Standardizes loading skeletons, empty states, and the table <caption>
  // accessibility fix across pages (each page used to hand-roll its own).
  GoPilot.renderTable = function (target, columns, rows, opts) {
    opts = opts || {};
    var el = typeof target === 'string' ? document.getElementById(target) : target;
    if (!el) return;
    var cols = columns || [];
    var caption = opts.caption
      ? '<caption class="sr-caption">' + GoPilot.esc(opts.caption) + '</caption>'
      : '';
    var head = '';
    for (var i = 0; i < cols.length; i++) {
      head += '<th scope="col">' + GoPilot.esc(cols[i].label) + '</th>';
    }
    var body = '';
    var list = rows || [];
    if (!list.length) {
      var span = cols.length || (opts.emptyColSpan || 1);
      body = '<tr><td colspan="' + span + '" class="table-empty">' +
        GoPilot.esc(opts.empty || 'Nothing here yet.') + '</td></tr>';
    } else {
      for (var r = 0; r < list.length; r++) {
        body += '<tr>';
        for (var c = 0; c < cols.length; c++) {
          var html = cols[c].render ? cols[c].render(list[r], r) : '';
          body += '<td>' + (html === null || html === undefined ? '' : html) + '</td>';
        }
        body += '</tr>';
      }
    }
    el.innerHTML =
      '<div class="table-wrap"><table' + (opts.tableId ? ' id="' + GoPilot.esc(opts.tableId) + '"' : '') + '>' +
      caption + '<thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table></div>';
  };

  // --- CSV export (RFC 4180) ---
  // Reads the RENDERED table DOM (no backend round trip) and downloads
  // it as "<pageName>-YYYYMMDD.csv" via a Blob. Columns whose header text
  // is empty or "Actions" (status dots, buttons) are skipped, as are
  // full-width placeholder rows (skeletons / empty states) so exports
  // contain real data only.
  GoPilot.exportTableCSV = function (tableId, pageName) {
    var table = typeof tableId === 'string' ? document.getElementById(tableId) : tableId;
    if (!table) {
      GoPilot.toast('error', 'Nothing to export yet.');
      return;
    }
    function csvField(v) {
      v = String(v === null || v === undefined ? '' : v);
      // RFC 4180: quote fields containing commas, quotes or newlines;
      // double embedded quotes.
      if (/[",\r\n]/.test(v)) v = '"' + v.replace(/"/g, '""') + '"';
      return v;
    }
    // Header row decides which columns are data.
    var skip = [];
    var headers = [];
    var headRow = table.querySelector('thead tr');
    if (headRow) {
      var ths = headRow.querySelectorAll('th');
      for (var i = 0; i < ths.length; i++) {
        var label = (ths[i].textContent || '').replace(/\s+/g, ' ').trim();
        if (!label || label.toLowerCase() === 'actions') {
          skip.push(i);
        } else {
          headers.push(label);
        }
      }
    }
    var lines = [headers.map(csvField).join(',')];
    var body = table.tBodies.length ? table.tBodies[table.tBodies.length - 1] : null;
    var rows = body ? body.rows : [];
    for (var r = 0; r < rows.length; r++) {
      if (rows[r].querySelector('td[colspan]')) continue; // skeleton / empty state
      var cells = [];
      for (var c = 0; c < rows[r].cells.length; c++) {
        if (skip.indexOf(c) >= 0) continue;
        cells.push(csvField((rows[r].cells[c].textContent || '').replace(/\s+/g, ' ').trim()));
      }
      if (cells.length) lines.push(cells.join(','));
    }
    var csv = lines.join('\r\n');
    var d = new Date();
    var stamp =
      d.getFullYear() +
      ('0' + (d.getMonth() + 1)).slice(-2) +
      ('0' + d.getDate()).slice(-2);
    var fname = (pageName || 'export') + '-' + stamp + '.csv';
    try {
      var blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      setTimeout(function () {
        if (a.parentNode) a.parentNode.removeChild(a);
        URL.revokeObjectURL(url);
      }, 100);
      GoPilot.toast('success', 'Exported ' + fname);
    } catch (e) {
      GoPilot.toast('error', 'Export failed: ' + (e.message || e));
    }
  };

  // Not-implemented badge — the honesty building block. Features that do
  // not exist yet render this instead of a working-looking button.
  GoPilot.badgeNI = function (label) {
    return '<span class="badge badge-ni" title="This feature is not implemented yet — '
      + 'no fake success will be reported">' + GoPilot.esc(label || 'Not implemented') + '</span>';
  };

  // --- i18n stub (F37) ---
  // A tiny foundation: maps keys to strings. Future work can load JSON
  // dictionaries per-locale; for now English is built in.
  GoPilot.i18n = {
    dict: {
      'nav.dashboard': 'Dashboard',
      'nav.servers': 'Servers',
      'nav.sites': 'Sites',
      'nav.deploy': 'Deploy',
      'nav.ssl': 'SSL',
      'nav.monitor': 'Monitor',
      'nav.keepalive': 'Keep-Alive',
      'nav.terminal': 'Terminal',
      'nav.files': 'Files',
      'nav.backups': 'Backups',
      'nav.cron': 'Cron Jobs',
      'nav.databases': 'Databases',
      'nav.security': 'Security',
      'nav.audit': 'Audit Log',
      'nav.system': 'System',
      'nav.overview': 'Overview',
      'nav.account': 'Account',
      'nav.logout': 'Log out',
      'topbar.signed_in_as': 'Signed in as',
    },
    t: function (key) {
      return GoPilot.i18n.dict[key] || key;
    },
    apply: function (root) {
      var scope = root || document;
      scope.querySelectorAll('[data-i18n]').forEach(function (el) {
        var key = el.getAttribute('data-i18n');
        var val = GoPilot.i18n.t(key);
        if (val) el.textContent = val;
      });
    },
  };

  // Apply i18n on DOM ready.
  document.addEventListener('DOMContentLoaded', function () {
    GoPilot.i18n.apply(document);
  });

  // --- Delegated click handler (F8) ---
  // Every button in the UI uses data-action="..." and is dispatched here.
  // Pages register handlers via GoPilot.actions = { ... }.
  GoPilot.actions = {};

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-action]');
    if (!btn) return;
    var action = btn.getAttribute('data-action');
    if (!action || action === 'noop') return;
    var handler = GoPilot.actions[action];
    if (typeof handler === 'function') {
      e.preventDefault();
      try {
        handler(btn, e);
      } catch (err) {
        console.error('action ' + action + ' failed', err);
        GoPilot.toast('error', 'Action failed: ' + (err.message || err));
      }
    }
  });

  // --- Sidebar toggle (F32) ---
  // The hamburger button in layout.html toggles .open on <nav.sidebar>.
  GoPilot.toggleSidebar = function (btn) {
    var sb = document.querySelector('.sidebar');
    if (!sb) return;
    var opened = sb.classList.toggle('open');
    if (btn) btn.setAttribute('aria-expanded', opened ? 'true' : 'false');
  };
  GoPilot.actions['toggle-sidebar'] = function (btn) { GoPilot.toggleSidebar(btn); };

  // Auto-close the sidebar when a link is clicked (mobile UX).
  document.addEventListener('click', function (e) {
    if (window.matchMedia('(max-width: 768px)').matches) {
      var link = e.target.closest('.sidebar-link');
      if (link) {
        var sb = document.querySelector('.sidebar');
        if (sb) sb.classList.remove('open');
      }
    }
  });

  // --- Logout (F17) ---
  // Replaces the dead HTMX hx-target="body" with a real fetch + redirect.
  GoPilot.logout = async function () {
    await GoPilot.api('POST', '/api/auth/logout');
    // Hard redirect to the login page so the cookies are truly cleared
    // from the document.location context.
    window.location.href = '/';
  };
  GoPilot.actions['logout'] = function () { GoPilot.logout(); };

  // --- Theme toggle (G27) ---
  // Reads/writes localStorage('gopilot-theme') and sets data-theme on <html>.
  // Supported values: 'dark' | 'light' | 'auto'. 'auto' follows the user's
  // OS preference via prefers-color-scheme. The layout's own nonce'd script
  // wires the #theme-toggle button click and persists the same key, so the
  // button and this module can never disagree.
  GoPilot.theme = (function () {
    var STORAGE_KEY = 'gopilot-theme';
    var VALID = ['dark', 'light', 'auto'];

    function resolveAuto() {
      return window.matchMedia &&
        window.matchMedia('(prefers-color-scheme: light)').matches
        ? 'light'
        : 'dark';
    }

    function effective(t) {
      return t === 'auto' ? resolveAuto() : t;
    }

    function apply(t) {
      var eff = effective(t);
      var root = document.documentElement;
      root.setAttribute('data-theme', eff);
      // Update the toggle button's icon visibility.
      var btn = document.getElementById('theme-toggle');
      if (btn) {
        // Show the sun icon when in dark mode (click to go light) and vice
        // versa. CSS handles which icon is visible via .icon-sun/.icon-moon.
        btn.dataset.theme = eff;
      }
    }

    function get() {
      var t;
      try { t = localStorage.getItem(STORAGE_KEY); } catch (e) { t = null; }
      if (VALID.indexOf(t) < 0) t = 'auto';
      return t;
    }

    function set(t) {
      if (VALID.indexOf(t) < 0) t = 'auto';
      try { localStorage.setItem(STORAGE_KEY, t); } catch (e) {}
      apply(t);
    }

    function toggle() {
      var current = effective(get());
      set(current === 'dark' ? 'light' : 'dark');
    }

    function init() {
      apply(get());
      // Re-apply when the OS preference changes (only matters under 'auto').
      if (window.matchMedia) {
        try {
          window.matchMedia('(prefers-color-scheme: light)').addEventListener(
            'change',
            function () { if (get() === 'auto') apply('auto'); }
          );
        } catch (e) { /* older browsers */ }
      }
    }

    return { get: get, set: set, toggle: toggle, init: init, effective: effective };
  })();

  GoPilot.actions['toggle-theme'] = function () { GoPilot.theme.toggle(); };

  // Run init ASAP so the page doesn't flash the wrong theme. The inline
  // script in layout.html's <head> also calls init() before paint; this one
  // is a safety net for pages that include app.js after the body.
  if (document.documentElement) {
    GoPilot.theme.init();
  }

  // Close modals on Escape. Also restores focus to the element that
  // opened each modal (a11y: focus must not stay on a hidden dialog) and
  // closes the mobile sidebar drawer, handing focus back to the hamburger
  // button so keyboard users are never stranded.
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('.modal-overlay.open').forEach(function (m) {
      m.classList.remove('open');
      untrapFocus(m);
      if (m.__prevFocus && m.__prevFocus.focus) {
        try { m.__prevFocus.focus(); } catch (err) { /* detached */ }
      }
    });
    var sb = document.querySelector('.sidebar.open');
    if (sb) {
      sb.classList.remove('open');
      var burger = document.querySelector('.hamburger');
      if (burger) {
        burger.setAttribute('aria-expanded', 'false');
        try { burger.focus(); } catch (err) { /* detached */ }
      }
    }
  });

  // --- Live notifications (/ws/notifications) ---
  // The server pushes REAL events now (alerts, server up/down, deploy
  // status, backup/SSL/cron outcomes) plus a heartbeat. The bell shows an
  // unread count; the panel lists the last events. Auto-reconnects with
  // backoff; on a 401-style close the next api() call will refresh or
  // redirect to login.
  GoPilot.notifications = (function () {
    var ws = null;
    var backoff = 1000;
    var manualClose = false;
    var handlers = [];
    var unread = 0;
    var listEl = null;
    var statusEl = null;
    var countEl = null;

    function connect() {
      if (manualClose) return;
      if (window.location.pathname === '/' || window.location.pathname === '/login') return;
      var proto = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
      try {
        ws = new WebSocket(proto + window.location.host + '/ws/notifications');
      } catch (e) {
        scheduleReconnect();
        return;
      }
      ws.onopen = function () {
        backoff = 1000;
        setStatus('live');
      };
      ws.onmessage = function (evt) {
        var data = {};
        try { data = JSON.parse(evt.data); } catch (e) { return; }
        if (data.type === 'heartbeat') return;
        if (data.type === 'hello') return;
        handleEvent(data);
      };
      ws.onclose = function () {
        setStatus('offline');
        scheduleReconnect();
      };
      ws.onerror = function () {
        try { ws.close(); } catch (e) {}
      };
    }

    function scheduleReconnect() {
      if (manualClose) return;
      setTimeout(connect, backoff);
      backoff = Math.min(backoff * 2, 30000);
    }

    function setStatus(s) {
      if (!statusEl) statusEl = document.getElementById('notif-status');
      if (statusEl) statusEl.textContent = s;
    }

    function handleEvent(evt) {
      for (var i = 0; i < handlers.length; i++) {
        try { handlers[i](evt); } catch (e) { console.error(e); }
      }
      // Default rendering: badge + panel + toast for warnings/criticals.
      if (evt.type !== 'heartbeat' && evt.type !== 'hello') {
        unread++;
        updateBadge();
        if (!listEl) listEl = document.getElementById('notif-list');
        if (listEl) {
          var li = document.createElement('li');
          li.className = 'notif-item notif-' + GoPilot.esc(evt.severity || 'info');
          li.innerHTML =
            '<span class="notif-msg">' + GoPilot.esc(evt.server_name ? evt.server_name + ': ' + evt.message : evt.message) + '</span>' +
            '<span class="notif-time">' + GoPilot.timeAgo(new Date((evt.ts || 0) * 1000).toISOString()) + '</span>';
          listEl.insertBefore(li, listEl.firstChild);
          while (listEl.children.length > 50) listEl.removeChild(listEl.lastChild);
        }
        if (evt.severity === 'warning' || evt.severity === 'critical') {
          GoPilot.toast(evt.severity === 'critical' ? 'error' : 'warn',
            (evt.server_name ? evt.server_name + ': ' : '') + evt.message);
        }
      }
    }

    function updateBadge() {
      if (!countEl) countEl = document.getElementById('notif-count');
      if (countEl) {
        countEl.textContent = String(unread);
        countEl.hidden = unread === 0;
      }
    }

    document.addEventListener('DOMContentLoaded', function () {
      if (document.getElementById('notif-bell')) connect();
    });

    return {
      connect: connect,
      on: function (fn) { handlers.push(fn); },
      markRead: function () {
        unread = 0;
        updateBadge();
      },
    };
  })();

  GoPilot.actions['toggle-notifications'] = function (btn) {
    var panel = document.getElementById('notif-panel');
    if (!panel) return;
    var show = panel.hidden;
    panel.hidden = !show;
    btn.setAttribute('aria-expanded', show ? 'true' : 'false');
    if (show) GoPilot.notifications.markRead();
  };

  // Clicking anywhere closes the notification panel.
  document.addEventListener('click', function (e) {
    var wrap = e.target.closest('.notif-wrap');
    var panel = document.getElementById('notif-panel');
    var bell = document.getElementById('notif-bell');
    if (panel && panel.hidden === false && !wrap) {
      panel.hidden = true;
      if (bell) bell.setAttribute('aria-expanded', 'false');
    }
  });

  // --- Server context: name, switcher, breadcrumbs ---
  // Fixes the "Server #3" placeholder: the sidebar shows the real server
  // name, a switcher jumps between servers keeping the current page, and
  // breadcrumbs give the location context. Only active on /servers/:id pages.
  GoPilot.serverContext = (function () {
    var PAGE_LABELS = {
      sites: 'Sites', projects: 'Deploy', ssl: 'SSL', monitor: 'Monitor',
      keepalive: 'Keep-Alive', files: 'Files', backups: 'Backups',
      cron: 'Cron Jobs', databases: 'Databases', security: 'Security',
      terminal: 'Terminal',
    };

    function currentServerID() {
      var m = window.location.pathname.match(/^\/servers\/(\d+)(\/.*)?$/);
      return m ? m[1] : null;
    }

    async function init() {
      var sid = document.body.getAttribute('data-server-id') || currentServerID();
      if (!sid) return;
      buildBreadcrumb(sid);
      var res = await GoPilot.api('GET', '/api/servers?limit=200');
      if (!res.ok || !Array.isArray(res.data)) return;
      var servers = res.data;
      var current = null;
      for (var i = 0; i < servers.length; i++) {
        if (String(servers[i].id) === String(sid)) current = servers[i];
      }
      // Sidebar: real server name.
      var nameEl = document.getElementById('sidebar-server-name');
      if (nameEl && current && current.name) {
        nameEl.textContent = current.name;
        // Re-render the breadcrumb now that the name is known, so the
        // title area shows "Servers / <server name>" instead of
        // "Servers / Server #<id>".
        buildBreadcrumb(sid, current.name);
      }
      // Switcher.
      var sel = document.getElementById('server-switcher');
      if (sel && servers.length) {
        var html = '';
        for (var s = 0; s < servers.length; s++) {
          var srv = servers[s];
          var selected = String(srv.id) === String(sid) ? ' selected' : '';
          var dot = srv.status === 'online' ? ' (online)' : '';
          html += '<option value="' + GoPilot.esc(srv.id) + '"' + selected + '>' +
            GoPilot.esc(srv.name || ('Server #' + srv.id)) + GoPilot.esc(dot) + '</option>';
        }
        sel.innerHTML = html;
        sel.addEventListener('change', function () {
          var m = window.location.pathname.match(/^\/servers\/(\d+)(\/.*)?$/);
          var rest = m && m[2] ? m[2] : '/monitor';
          window.location.href = '/servers/' + sel.value + rest;
        });
      }
    }

    function buildBreadcrumb(sid, name) {
      var bc = document.getElementById('breadcrumb');
      if (!bc) return;
      var m = window.location.pathname.match(/^\/servers\/(\d+)(\/.*)?$/);
      var parts = [
        '<a href="/dashboard">Home</a>',
      ];
      if (m) {
        parts.push('<a href="/servers">Servers</a>');
        parts.push('<a href="/servers/' + GoPilot.esc(sid) + '/monitor">' +
          GoPilot.esc(name || 'Server #' + sid) + '</a>');
        if (m[2]) {
          var seg = m[2].split('/').filter(Boolean)[0];
          var label = PAGE_LABELS[seg];
          if (label) parts.push('<span aria-current="page">' + GoPilot.esc(label) + '</span>');
        }
      } else if (window.location.pathname !== '/dashboard') {
        var page = window.location.pathname.split('/').filter(Boolean)[0];
        var l = PAGE_LABELS[page] || (page ? page.charAt(0).toUpperCase() + page.slice(1) : '');
        if (l) parts.push('<span aria-current="page">' + GoPilot.esc(l) + '</span>');
      } else {
        parts.push('<span aria-current="page">Dashboard</span>');
      }
      bc.innerHTML = parts.join('<span class="crumb-sep" aria-hidden="true">/</span>');
    }

    document.addEventListener('DOMContentLoaded', function () {
      init();
    });
    return { init: init };
  })();
})();
