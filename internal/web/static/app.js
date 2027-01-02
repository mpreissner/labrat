// labrat console. Inline handlers are blocked by CSP, so everything is wired here.
(function () {
  "use strict";
  var root = document.documentElement;
  var store = {
    get: function (k) { try { return localStorage.getItem("labrat." + k); } catch (e) { return null; } },
    set: function (k, v) { try { localStorage.setItem("labrat." + k, v); } catch (e) { /* private mode */ } }
  };

  // ---- theme (applied before first paint as far as a deferred script allows) ----
  var theme = store.get("theme");
  if (theme) root.setAttribute("data-theme", theme);
  var density = store.get("density");
  if (density) root.setAttribute("data-density", density);
  function toggleDensity() {
    var next = root.getAttribute("data-density") === "compact" ? "comfortable" : "compact";
    root.setAttribute("data-density", next);
    store.set("density", next);
  }
  function toggleTheme() {
    var dark = root.getAttribute("data-theme") === "dark" ||
      (!root.getAttribute("data-theme") && matchMedia("(prefers-color-scheme: dark)").matches);
    var next = dark ? "light" : "dark";
    root.setAttribute("data-theme", next);
    store.set("theme", next);
  }

  // ---- pane sizes ----
  ["tree-w", "tasks-h"].forEach(function (k) {
    var v = store.get(k);
    if (v) root.style.setProperty("--" + k, v);
  });
  function initShell() {
    if (!document.body.classList.contains("console")) return;
    if (store.get("tasks-collapsed") === "1") document.body.classList.add("tasks-collapsed");
    document.querySelectorAll("[data-split]").forEach(function (bar) {
      var key = bar.getAttribute("data-split"), vertical = key === "tree-w";
      bar.addEventListener("pointerdown", function (e) {
        e.preventDefault();
        bar.setPointerCapture(e.pointerId);
        function move(ev) {
          var px = vertical ? ev.clientX : window.innerHeight - ev.clientY;
          var min = vertical ? 160 : 60, max = vertical ? window.innerWidth * 0.5 : window.innerHeight - 160;
          px = Math.max(min, Math.min(max, px));
          root.style.setProperty("--" + key, px + "px");
          if (!vertical) document.body.classList.remove("tasks-collapsed");
        }
        function up() {
          bar.removeEventListener("pointermove", move);
          bar.removeEventListener("pointerup", up);
          store.set(key, getComputedStyle(root).getPropertyValue("--" + key).trim());
          if (!vertical) store.set("tasks-collapsed", "0");
        }
        bar.addEventListener("pointermove", move);
        bar.addEventListener("pointerup", up);
      });
      if (!vertical) {
        bar.addEventListener("dblclick", toggleTasks);
        bar.addEventListener("keydown", function (e) { if (e.key === "Enter") toggleTasks(); });
      }
    });
    restoreTree();
    markTree();
    openJobFromWorkspace();
  }
  function toggleTasks() {
    var c = document.body.classList.toggle("tasks-collapsed");
    document.body.classList.toggle("tasks-open");
    store.set("tasks-collapsed", c ? "1" : "0");
  }

  // ---- tree ----
  // scroll: bring the selection into view (navigation), not on a refresh.
  function markTree(scroll) {
    var tree = document.getElementById("tree");
    if (!tree) return;
    var path = location.pathname, best = null, bestLen = -1;
    tree.querySelectorAll("a.row").forEach(function (a) {
      a.removeAttribute("aria-current");
      var href = a.getAttribute("href");
      var hit = href === "/" ? path === "/" || path.indexOf("/jobs") === 0 :
        path === href || path.indexOf(href + "/") === 0;
      if (hit && href.length > bestLen) { best = a; bestLen = href.length; }
    });
    if (best) {
      best.setAttribute("aria-current", "page");
      // Open the ancestors so the selection is visible, then bring it into view.
      for (var d = best.parentElement.closest("details"); d; d = d.parentElement.closest("details")) {
        if (d.querySelector(":scope > summary") !== best.parentElement) d.open = true;
      }
      if (scroll !== false) best.scrollIntoView({ block: "nearest" });
    }
  }
  function openState() {
    try { return JSON.parse(store.get("tree-open") || "{}"); } catch (e) { return {}; }
  }
  function restoreTree() {
    var st = openState();
    document.querySelectorAll("#tree details[data-key]").forEach(function (d) {
      var k = d.getAttribute("data-key");
      if (k in st) d.open = st[k];
    });
    applyFilter();
  }
  document.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d.matches || !d.matches("#tree details[data-key]") || d.dataset.filtering) return;
    var st = openState();
    st[d.getAttribute("data-key")] = d.open;
    store.set("tree-open", JSON.stringify(st));
  }, true);
  function applyFilter() {
    var input = document.querySelector("[data-tree-filter]");
    var q = input ? input.value.trim().toLowerCase() : "";
    var tree = document.getElementById("tree");
    if (!tree) return;
    function walk(el) {
      // Returns whether el (a details or leaf) has a match.
      var row = el.querySelector(":scope > summary > .row, :scope > .row") || el.querySelector(".row");
      var self = !q || (row && row.textContent.toLowerCase().indexOf(q) >= 0);
      var kids = el.querySelectorAll(":scope > .kids > details, :scope > .kids > .leaf");
      var any = false;
      kids.forEach(function (k) { if (walk(k)) any = true; });
      var show = self || any;
      el.classList.toggle("hidden", !show);
      if (el.tagName === "DETAILS" && q && any) { el.dataset.filtering = "1"; el.open = true; delete el.dataset.filtering; }
      return show;
    }
    tree.querySelectorAll(".tree-body > details, .tree-body > .leaf").forEach(walk);
  }
  document.addEventListener("input", function (e) {
    if (e.target.matches("[data-tree-filter]")) applyFilter();
  });
  document.addEventListener("keydown", function (e) {
    var t = e.target;
    if (t.matches && t.matches("[data-tree-filter]")) {
      if (e.key === "Escape") { t.value = ""; applyFilter(); restoreTree(); }
      if (e.key === "ArrowDown") { e.preventDefault(); focusRow(0); }
      return;
    }
    if (t.matches && t.matches("#tree .row")) {
      var rows = visibleRows(), i = rows.indexOf(t);
      var d = t.closest("summary") ? t.closest("details") : null;
      if (e.key === "ArrowDown") { e.preventDefault(); focusRow(i + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); focusRow(i - 1); }
      else if (e.key === "ArrowRight" && d && !d.open) { e.preventDefault(); d.open = true; }
      else if (e.key === "ArrowLeft") {
        e.preventDefault();
        if (d && d.open) d.open = false;
        else { var p = t.closest(".kids"); if (p) { var r = p.parentElement.querySelector(":scope > summary > .row"); if (r) r.focus(); } }
      }
    }
  });
  function visibleRows() {
    return Array.prototype.filter.call(document.querySelectorAll("#tree a.row"), function (a) { return a.offsetParent !== null; });
  }
  function focusRow(i) {
    var rows = visibleRows();
    if (rows.length) rows[Math.max(0, Math.min(rows.length - 1, i))].focus();
  }

  // ---- task pane and job modal ----
  function openJob(id) {
    var dlg = document.getElementById("jobdialog");
    if (!dlg || !window.htmx) return;
    htmx.ajax("GET", "/jobs/" + id + "/log", { target: "#jobdialog-body", swap: "innerHTML" }).then(function () {
      if (!dlg.open) dlg.showModal();
      stickLog();
    });
  }
  function openJobFromWorkspace() {
    var ws = document.getElementById("workspace");
    var id = ws && ws.getAttribute("data-open-job");
    if (id) { ws.removeAttribute("data-open-job"); openJob(id); }
    else openJobFromURL();
  }
  // An action redirects back to its page with ?job=N: open that job over the
  // page, then drop the parameter so a reload or Back does not reopen it.
  function openJobFromURL() {
    var p = new URLSearchParams(location.search), id = p.get("job");
    if (!id) return;
    p.delete("job");
    var qs = p.toString();
    history.replaceState(history.state, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
    openJob(id);
  }
  document.addEventListener("htmx:pushedIntoHistory", openJobFromURL);
  document.addEventListener("dblclick", function (e) {
    var tr = e.target.closest("tr[data-job]");
    if (tr) openJob(tr.getAttribute("data-job"));
  });
  document.addEventListener("click", function (e) {
    var tr = e.target.closest("#tasks tr[data-job]");
    if (tr && matchMedia("(pointer: coarse)").matches) openJob(tr.getAttribute("data-job"));
    var tt = e.target.closest("[data-toggle-tree]");
    if (tt) document.body.classList.toggle("tree-open");
    else if (e.target.closest("#tree a.row")) document.body.classList.remove("tree-open");
    if (e.target.closest("[data-theme-toggle]")) toggleTheme();
    if (e.target.closest("[data-density-toggle]")) toggleDensity();
    // dropdown menus close on an outside click or once an item is chosen
    document.querySelectorAll("details.menu[open]").forEach(function (m) {
      if (!m.contains(e.target) || e.target.closest(".menu-list button, .menu-list a")) m.removeAttribute("open");
    });
    var toast = e.target.closest(".toast[data-job]");
    if (toast) { openJob(toast.getAttribute("data-job")); toast.remove(); }
    var b = e.target.closest("[data-close-dialog]");
    if (b) { var d = b.closest("dialog"); if (d) d.close(); }
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && e.target.matches && e.target.matches("tr[data-job]")) openJob(e.target.getAttribute("data-job"));
  });
  document.addEventListener("close", function (e) {
    if (e.target.id !== "jobdialog") return;
    document.getElementById("jobdialog-body").innerHTML = ""; // stops the log poller
    if (/^\/jobs\/\d+$/.test(location.pathname)) history.replaceState(history.state, "", "/jobs");
  }, true);

  function parseActive(s) {
    var m = {};
    (s || "").split(",").forEach(function (p) {
      if (!p) return;
      var i = p.indexOf(":");
      m[p.slice(0, i)] = p.slice(i + 1);
    });
    return m;
  }
  var lastActive = null;
  function watchTasks() {
    var t = document.getElementById("tasks");
    if (!t) return;
    var now = parseActive(t.getAttribute("data-active"));
    if (lastActive) {
      var reloadWs = false;
      Object.keys(lastActive).forEach(function (id) {
        if (id in now) return;
        var host = lastActive[id];
        if (location.pathname.indexOf("/hosts/" + host) === 0) reloadWs = true;
        var tr = t.querySelector('tr[data-job="' + id + '"]');
        if (tr) toast(id, tr.getAttribute("data-kind") + " on " + tr.getAttribute("data-host") + ": " + tr.getAttribute("data-status"), tr.getAttribute("data-status"));
      });
      if (Object.keys(lastActive).some(function (id) { return !(id in now); })) {
        htmx.trigger(document.body, "refresh-tree");
        if (reloadWs && !document.querySelector("dialog[open]") && !document.querySelector("#workspace form :focus")) {
          htmx.ajax("GET", location.pathname + location.search, { target: "#workspace", swap: "outerHTML" });
        }
      }
    }
    lastActive = now;
  }
  function toast(id, text, status) {
    var box = document.getElementById("toasts");
    if (!box) return;
    var el = document.createElement("div");
    el.className = "toast " + (status || "");
    el.setAttribute("data-job", id);
    el.textContent = "#" + id + " " + text;
    box.appendChild(el);
    setTimeout(function () { el.remove(); }, 8000);
  }

  // ---- htmx wiring ----
  document.addEventListener("htmx:afterSwap", function (e) {
    var d = e.detail.target;
    if (d && d.id === "patchdialog" && !d.open) d.showModal();
  });
  // The tree is its own scroll box and a refresh replaces it: keep the
  // position across the swap.
  var treeScroll = null;
  document.addEventListener("htmx:beforeSwap", function (e) {
    var t = e.detail.target;
    if (t && t.id === "tree") treeScroll = t.scrollTop;
  });
  document.addEventListener("htmx:afterSettle", function (e) {
    var el = e.detail.elt;
    if (!el) return;
    if (el.id === "tree") {
      restoreTree();
      markTree(false);
      if (treeScroll !== null) { el.scrollTop = treeScroll; treeScroll = null; }
    }
    if (el.id === "tasks") watchTasks();
    if (el.id === "workspace") { markTree(); openJobFromWorkspace(); navMark(); }
    stickLog();
  });
  document.addEventListener("htmx:afterRequest", function (e) {
    var cfg = e.detail.requestConfig;
    if (!cfg || cfg.verb !== "post" || !e.detail.successful) return;
    var dlg = e.detail.elt.closest && e.detail.elt.closest("dialog");
    if (dlg) dlg.close();
    htmx.trigger(document.body, "refresh-tasks");
    htmx.trigger(document.body, "refresh-tree");
  });
  window.addEventListener("popstate", function () { setTimeout(function () { markTree(); navMark(); }, 0); });
  function navMark() {
    document.querySelectorAll(".top nav a").forEach(function (a) {
      var h = a.getAttribute("href");
      a.classList.toggle("on", h === "/" ? location.pathname === "/" : location.pathname.indexOf(h) === 0);
    });
  }

  // Keep the job log scrolled to the newest line while it is being followed.
  function stickLog() {
    var pre = document.querySelector("#joblog pre.log");
    if (pre && pre.dataset.free !== "1") pre.scrollTop = pre.scrollHeight;
  }

  // Confirmation for any non-htmx form that still carries data-confirm.
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  }, true);
  // Keep the queue button and confirm prompt in step with the ticked hosts.
  document.addEventListener("change", function (e) {
    var f = e.target.closest("form[data-patchform]");
    if (!f || e.target.name !== "host") return;
    var n = f.querySelectorAll('input[name="host"]:checked').length;
    var btn = f.querySelector("[data-count]");
    if (btn) { btn.textContent = "Queue " + n + " job" + (n === 1 ? "" : "s"); btn.disabled = n === 0; }
    f.setAttribute("hx-confirm", "Queue " + n + " apply job" + (n === 1 ? "" : "s") + "?");
  });

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { initShell(); watchTasks(); stickLog(); });
  else { initShell(); watchTasks(); stickLog(); }
})();
