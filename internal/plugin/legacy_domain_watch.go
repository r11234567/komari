package plugin

import "strings"

var legacyDomainWatchEntryEdits = strings.NewReplacer(
	`async function dailyCheck(simulate) {`, `let runningCheck;
  function dailyCheck(simulate) {
    if (!runningCheck) runningCheck = runDailyCheck(simulate).finally(() => { runningCheck = null; });
    return runningCheck;
  }
  async function runDailyCheck(simulate) {`,
	`const daysLeft = simulateExpired ? -1 : Math.ceil((expMs - Date.now()) / DAY_MS);`, `const remaining = (expMs - Date.now()) / DAY_MS;
        const daysLeft = simulateExpired ? -1 : remaining < 0 ? Math.floor(remaining) : Math.ceil(remaining);`,
)

var legacyDomainWatchPageEdits = strings.NewReplacer(
	`  <div id="result" class="hidden"></div>`, `  <div id="result" class="hidden"></div>
  <section class="card">
    <h2>到期提醒</h2>
    <button type="button" id="check-domains">检查监控域名</button>
    <button type="button" id="test-notification">发送测试通知</button>
    <p class="muted" role="status" id="monitor-status"></p>
  </section>`,
	`btn.addEventListener("click", query);`, `btn.addEventListener("click", query);
const monitorStatus = document.getElementById("monitor-status");
const checkDomains = document.getElementById("check-domains");
const testNotification = document.getElementById("test-notification");
async function runMonitorAction(action) {
  checkDomains.disabled = testNotification.disabled = true;
  monitorStatus.textContent = "正在处理…";
  try {
    const response = await fetch("/api/plugin/domainwatch/" + action, { method: "POST" });
    const result = await response.json();
    if (!response.ok) throw new Error(result.message || "操作失败（HTTP " + response.status + "）");
    monitorStatus.textContent = action === "check"
      ? "检查 " + result.checked + " 个域名，提醒 " + result.reminded.length + " 个，失败 " + result.failed.length + " 个。" +
        (result.failed.length ? " " + result.failed.join("；") : "")
      : result.message;
  } catch (err) {
    monitorStatus.textContent = err.message || String(err);
  } finally {
    checkDomains.disabled = testNotification.disabled = false;
  }
}
checkDomains.addEventListener("click", () => runMonitorAction("check"));
testNotification.addEventListener("click", () => runMonitorAction("test-notify"));`,
)
