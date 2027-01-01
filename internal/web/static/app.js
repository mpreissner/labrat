// Confirmation prompts for destructive forms (inline handlers are blocked by CSP).
document.addEventListener("submit", function (e) {
  var msg = e.target.getAttribute("data-confirm");
  if (msg && !window.confirm(msg)) e.preventDefault();
}, true);
// Keep the job log scrolled to the newest line while it is being followed.
function stickLog() {
  var pre = document.querySelector("#joblog pre.log");
  if (pre && pre.dataset.free !== "1") pre.scrollTop = pre.scrollHeight;
}
document.addEventListener("DOMContentLoaded", stickLog);
document.addEventListener("htmx:afterSwap", stickLog);
// Patch-set modal: the dashboard loads it into #patchdialog through htmx.
document.addEventListener("htmx:afterSwap", function (e) {
  var d = e.detail.target;
  if (d && d.id === "patchdialog" && !d.open) d.showModal();
});
document.addEventListener("click", function (e) {
  var b = e.target.closest("[data-close-dialog]");
  if (b) { var d = b.closest("dialog"); if (d) d.close(); }
});
// Keep the queue button and confirm prompt in step with the ticked hosts.
document.addEventListener("change", function (e) {
  var f = e.target.closest("form[data-patchform]");
  if (!f || e.target.name !== "host") return;
  var n = f.querySelectorAll('input[name="host"]:checked').length;
  var btn = f.querySelector("[data-count]");
  if (btn) { btn.textContent = "Queue " + n + " job" + (n === 1 ? "" : "s"); btn.disabled = n === 0; }
  f.setAttribute("data-confirm", "Queue " + n + " apply job" + (n === 1 ? "" : "s") + "?");
});
