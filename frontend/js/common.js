window.MF = {
  tokenKey: "malframe_token",
  getToken() { try { return sessionStorage.getItem(this.tokenKey) || ""; } catch (_) { return ""; } },
  setToken(token) {
    try {
      if (token) sessionStorage.setItem(this.tokenKey, token);
      else sessionStorage.removeItem(this.tokenKey);
    } catch (_) {}
  },
  headers(extra) {
    const h = Object.assign({}, extra || {});
    const token = this.getToken();
    if (token) h["X-Malframe-Token"] = token;
    return h;
  },
  wireChrome() {
    const btn = document.getElementById("btn-logout");
    if (btn && !btn.dataset.bound) {
      btn.dataset.bound = "1";
      btn.onclick = async () => {
        try { await this.post("/api/logout", {}); } catch (_) {}
        this.setToken("");
        location.href = "/login";
      };
    }
    document.querySelectorAll("nav.mf-bottom a").forEach((a) => {
      if (location.pathname.endsWith(a.getAttribute("href"))) a.classList.add("active");
    });
  },
  chipForStatus(st) {
    const s = String(st || "");
    if (["失败", "截断", "坏魔数", "越界"].some((x) => s.includes(x))) return '<span class="chip warn">' + s + "</span>";
    if (["正式", "已签发", "已完成"].some((x) => s.includes(x))) return '<span class="chip ok">' + s + "</span>";
    return '<span class="chip">' + s + "</span>";
  },
  async boot(title) {
    this.wireChrome();
    let me = null;
    try { me = await this.get("/api/me"); } catch (_) { me = null; }
    if (!me || !me.user) { location.href = "/login"; return; }
    this.canWrite = me.user.role === "dispatcher";
    const banner = document.getElementById("session-banner");
    if (banner) banner.textContent = me.user.username + " · " + me.user.role + (title ? " · " + title : "");
    if (!this.canWrite) {
      document.querySelectorAll("[data-write-only]").forEach((el) => {
        el.style.opacity = .5;
        el.querySelectorAll("input,button,select,textarea").forEach(i => i.disabled = true);
      });
    }
    this.renderChainHint();
  },
  renderChainHint() {
    const box = document.getElementById("triage-hint");
    if (!box) return;
    this.get("/api/gate/triage").then((data) => {
      if (!data.items || !data.items.length) {
        box.innerHTML = '<span class="chip ok">当前无阻断提示</span>';
        return;
      }
      box.innerHTML = "<p class=\"muted\">共 " + data.count + " 条</p><ul>" +
        data.items.slice(0, 12).map(i => "<li>" + this.chipForStatus(i.kind) + " " + i.ref + " · " + i.text + "</li>").join("") +
        "</ul>";
    }).catch((e) => { box.textContent = e.message || String(e); });
  },
  renderReadiness(el, readiness) {
    if (!el || !readiness) return;
    el.innerHTML = "<p>" + (readiness.summary_zh || "") + "</p>" + (readiness.checks || []).map(c =>
      '<div class="chip ' + (c.ok ? "ok" : "warn") + '">' + c.title + ": " + (c.ok ? "可继续" : "阻断") + '</div> <span class="muted">' + c.detail + "</span><br/>"
    ).join("");
  },
  async get(url) {
    const r = await fetch(url, { credentials: "same-origin", headers: this.headers() });
    if (r.status === 401) { this.setToken(""); location.href = "/login"; throw new Error("未登录"); }
    return r.json();
  },
  async post(url, body) {
    const r = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify(body || {})
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || data.reason || ("HTTP " + r.status));
    return data;
  },
  async api(method, url, body) {
    if (method === "GET") return this.get(url);
    const data = await this.post(url, body);
    if (data.token) this.setToken(data.token);
    return data;
  },
  renderTable(el, rows, prefer) {
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = "<p class=\"muted\">暂无数据</p>"; return; }
    const keys = prefer && prefer.length ? [...new Set([...prefer, ...Object.keys(rows[0])])] : Object.keys(rows[0]);
    el.innerHTML = "<table><thead><tr>" + keys.map(k => "<th>" + k + "</th>").join("") + "</tr></thead><tbody>" +
      rows.map(r => "<tr>" + keys.map(k => {
        if (k === "status") return "<td>" + MF.chipForStatus(r[k]) + "</td>";
        return "<td>" + (r[k] ?? "") + "</td>";
      }).join("") + "</tr>").join("") + "</tbody></table>";
  },
  flash(msg, err) {
    const bar = document.getElementById("flash-bar");
    if (!bar) { alert(msg); return; }
    bar.classList.remove("hidden");
    bar.classList.toggle("err", !!err);
    bar.textContent = String(msg && msg.message ? msg.message : msg);
  }
};

/* 盖章齐套门：缺项锁 / 齐套可盖 / 已盖章 —— 同一键仅一种现行结局，四面同显。 */
MF.gate = {
  ITEM_ZH: { sniff: "嗅探态", checksum: "校验摘要", bounds: "内层越界" },
  async board() { return MF.get("/api/gate/stamp_board"); },
  async status(rptNo) { return MF.get("/api/gate/stamp_status?rpt_no=" + encodeURIComponent(rptNo || "")); },
  verdictChip(v) {
    if (v === "缺项锁") return '<span class="chip warn">缺项锁</span>';
    if (v === "齐套可盖") return '<span class="chip ok">齐套可盖</span>';
    if (v === "已盖章") return '<span class="chip">已盖章</span>';
    return '<span class="chip">' + (v || "未知") + "</span>";
  },
  itemChips(k) {
    const items = k.items || {};
    return ["sniff", "checksum", "bounds"].map((key) => {
      const it = items[key] || {};
      return '<span class="chip ' + (it.ok ? "ok" : "warn") + '" title="' + (it.detail || "") + '">' +
        this.ITEM_ZH[key] + (it.ok ? "·齐" : "·缺") + "</span>";
    }).join("");
  },
  keyRow(k) {
    const miss = (k.missing_zh || []).join("、");
    return '<div class="lock-row">' + this.verdictChip(k.verdict) + " <b>" + (k.rpt_no || "（空键）") + "</b> " +
      this.itemChips(k) +
      (miss ? ' <span class="muted">缺：' + miss + "，整笔打回</span>" : "") +
      (k.official_count ? ' <span class="muted">正式盖章×' + k.official_count + "</span>" : "") +
      "</div>";
  },
  async renderBoard(el) {
    if (!el) return;
    try {
      const b = await this.board();
      if (!b.keys || !b.keys.length) {
        el.innerHTML = '<span class="chip ok">当前无缺口键</span>';
        return;
      }
      el.innerHTML = b.keys.map((k) => this.keyRow(k)).join("") +
        '<p class="muted">正式盖章计数 ' + b.official_total + " · 缺项键 " + b.gap_count +
        " · 同一键仅一种现行结局，缺项徽与齐套可盖徽不并写</p>";
    } catch (e) { el.textContent = e.message || String(e); }
  },
  renderWaterfall(el, wf) {
    if (!el || !wf) return;
    const max = Math.max(wf.budget_ms || 1, wf.total_ms || 0, 1);
    const rows = (wf.stages || []).map((s) => {
      const w = Math.max(1, Math.min(100, (s.ms / max) * 100));
      return '<div class="wf-row"><span class="wf-name">' + s.name + "</span>" +
        '<span class="wf-track"><span class="wf-fill" style="width:' + w + '%"></span>' +
        '<span class="wf-budget" style="left:' + Math.min(100, (wf.budget_ms / max) * 100) + '%"></span></span>' +
        '<span class="wf-ms">' + s.ms + "ms</span></div>";
    }).join("");
    el.innerHTML = rows + "<p>" +
      (wf.within_budget ? '<span class="chip ok">瀑布在预算内</span>' : '<span class="chip warn">瀑布超预算</span>') +
      ' <span class="muted">合计 ' + wf.total_ms + "ms / 值班预算 " + wf.budget_ms + "ms</span></p>";
  },
  renderReconcile(el, rec) {
    if (!el || !rec) return;
    el.innerHTML =
      (rec.consistent ? '<span class="chip ok">账实齐套一致</span>' : '<span class="chip warn">账实不符</span>') +
      ' <span class="muted">正式盖章 ' + rec.official_count + " · 缺项影子盖章 " + rec.shadow_count +
      " · 嗅探齐 " + (rec.edges ? rec.edges.sniff : 0) + " · 校验齐 " + (rec.edges ? rec.edges.checksum : 0) +
      " · 越界齐 " + (rec.edges ? rec.edges.bounds : 0) + "</span>" +
      ((rec.shadow && rec.shadow.length)
        ? "<ul>" + rec.shadow.map((s) => "<li>" + s.rel_no + " / " + s.rpt_no + " 缺：" + (s.missing || []).join("、") + "</li>").join("") + "</ul>"
        : "");
  },
};
MF.wireChrome();
