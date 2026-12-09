/* 畸形字节流台 · 放行签发 · 盖章工作台 */
(function () {
  const api = "/api/releases";
  const title = "放行签发";
  let booted = false;

  async function refresh() {
    const rows = await MF.get(api);
    MF.renderTable(document.getElementById("data-table"), rows.items || [], ["id", "status", "rel_no"]);
    const sum = await MF.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
    await MF.gate.renderBoard(document.getElementById("stamp-gate-box"));
    await loadWaterfall();
    await loadReconcile();
  }

  async function loadWaterfall() {
    try {
      MF.gate.renderWaterfall(document.getElementById("waterfall-box"), await MF.get("/api/gate/waterfall"));
    } catch (e) {
      const el = document.getElementById("waterfall-box");
      if (el) el.textContent = e.message || String(e);
    }
  }

  async function loadReconcile() {
    try {
      MF.gate.renderReconcile(document.getElementById("reconcile-box"), await MF.get("/api/gate/reconcile"));
    } catch (e) {
      const el = document.getElementById("reconcile-box");
      if (el) el.textContent = e.message || String(e);
    }
  }

  /* 齐套门校检：缺项锁 ↔ 齐套可盖 二选一；缺项时盖章意图禁止再点。 */
  function canWrite() { return booted && MF.canWrite !== false; }

  async function refreshGate() {
    const form = document.getElementById("action-form");
    const badge = document.getElementById("gate-badge");
    const submit = form.querySelector('button[type="submit"]');
    const rpt = form.querySelector('input[name="rpt_no"]').value.trim();
    if (!rpt) {
      badge.innerHTML = '<span class="chip">输入报告单号后校检齐套</span>';
      submit.disabled = true;
      return;
    }
    try {
      const st = await MF.gate.status(rpt);
      if (st.verdict === "已盖章") {
        badge.innerHTML = MF.gate.verdictChip("已盖章") + ' <span class="muted">同键已有正式盖章，禁止重盖</span>';
        submit.disabled = true;
      } else if (st.complete) {
        badge.innerHTML = MF.gate.verdictChip("齐套可盖") + " " + MF.gate.itemChips(st);
        submit.disabled = !canWrite();
      } else {
        badge.innerHTML = MF.gate.verdictChip("缺项锁") + " " + MF.gate.itemChips(st) +
          ' <span class="muted">缺：' + (st.missing_zh || []).join("、") + "，整笔打回</span>";
        submit.disabled = true;
      }
    } catch (e) {
      badge.textContent = e.message || String(e);
      submit.disabled = true;
    }
  }

  function bind() {
    MF.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => MF.flash(e, true));
    const form = document.getElementById("action-form");
    form.querySelector('input[name="rpt_no"]').addEventListener("input", () => { refreshGate(); });
    form.onsubmit = async (e) => {
      e.preventDefault();
      const reject = document.getElementById("reject-box");
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await MF.post("/api/gate/stamp", body);
        reject.innerHTML = "盖章拒因：暂无";
        MF.flash("盖章已落：齐套出仓", false);
        e.target.reset();
        await refresh();
        await refreshGate();
      } catch (ex) {
        reject.innerHTML = '<span class="chip warn">盖章拒因</span> ' + (ex.message || ex);
        MF.flash(ex, true);
        await refresh();
        await refreshGate();
      }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await MF.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        MF.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { MF.flash(ex, true); }
    };

  }
  function start() {
    bind();
    setTimeout(async () => {
      try { await MF.boot(title); booted = true; await refresh(); await refreshGate(); }
      catch (e) { MF.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
