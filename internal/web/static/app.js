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
