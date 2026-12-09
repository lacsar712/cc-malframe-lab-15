# -*- coding: utf-8 -*-
"""盖章齐套门：嗅探态 / 校验摘要 / 内层越界三项缺一即整笔打回。

- 三项缺一则盖章请求整笔打回，不落任何盖章行。
- 双岗同点盖章由 BEGIN IMMEDIATE + 部分唯一索引串行，同键只落一行正式盖章。
- 缺项影子盖章（链不齐却挂着正式态的行）不计入正式计数，对账即红。
- 盖章工作台首屏瀑布分段计时，对照值班预算。
"""
from __future__ import annotations

import sqlite3
import time
from typing import Any

from db import audit, connect, now_iso

# 三项齐套检查
GATE_ITEMS = ("sniff", "checksum", "bounds")
ITEM_ZH = {"sniff": "嗅探态", "checksum": "校验摘要", "bounds": "内层越界"}

# 正式盖章状态（计入正式计数）
OFFICIAL_STATUSES = ("已签发", "正式")
# 嗅探态坏态 / 内层越界坏态
BAD_SNIFF = ("坏魔数", "截断", "失败")
BAD_BOUNDS = ("越界", "截断", "失败")

# 盖章工作台首屏瀑布值班预算（毫秒）
WATERFALL_BUDGET_MS = 1500.0

# 现行结局：同一键在盖章工作台与对抗回看只此一种
VERDICT_GAP = "缺项锁"
VERDICT_READY = "齐套可盖"
VERDICT_STAMPED = "已盖章"


class StampRejected(ValueError):
    """盖章整笔打回。reason 为盖章拒因，missing 为缺项键列表。"""

    def __init__(self, reason: str, missing: list[str] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.missing = list(missing or [])


def _row(conn, sql: str, args: tuple) -> dict[str, Any] | None:
    r = conn.execute(sql, args).fetchone()
    return dict(r) if r else None


def chain_edges(conn, rpt_no: str) -> dict[str, Any]:
    """沿 报告→核验→归档→解压→帧→样本 走出三条边所挂靠的行。"""
    rpt = _row(conn, "SELECT * FROM fight_report WHERE rpt_no=? ORDER BY id DESC LIMIT 1", (rpt_no,))
    chk = _row(conn, "SELECT * FROM checksum_verify WHERE chk_no=? ORDER BY id DESC LIMIT 1", (rpt["chk_no"],)) if rpt else None
    arc = _row(conn, "SELECT * FROM archive_expand WHERE arc_no=? ORDER BY id DESC LIMIT 1", (chk["arc_no"],)) if chk else None
    job = _row(conn, "SELECT * FROM inflate_job WHERE job_no=? ORDER BY id DESC LIMIT 1", (arc["job_no"],)) if arc else None
    frm = _row(conn, "SELECT * FROM frame_parse WHERE frame_no=? ORDER BY id DESC LIMIT 1", (job["frame_no"],)) if job else None
    smp = _row(conn, "SELECT * FROM sample_inbound WHERE sample_tag=? ORDER BY id DESC LIMIT 1", (frm["sample_tag"],)) if frm else None
    return {
        "report": rpt, "checksum_row": chk, "archive_row": arc,
        "inflate_row": job, "frame_row": frm, "sample_row": smp,
    }


def completeness(conn, rpt_no: str) -> dict[str, Any]:
    """单键齐套判定：嗅探态 / 校验摘要 / 内层越界三项逐项落定。"""
    rpt_no = str(rpt_no or "").strip()
    edges = chain_edges(conn, rpt_no) if rpt_no else {k: None for k in
        ("report", "checksum_row", "archive_row", "inflate_row", "frame_row", "sample_row")}
    items: dict[str, dict[str, Any]] = {}

    frm = edges["frame_row"]
    if frm and frm.get("magic_hex") and str(frm.get("status")) not in BAD_SNIFF:
        items["sniff"] = {"ok": True, "detail": f"帧{frm.get('frame_no')}魔数{frm.get('magic_hex')}在册"}
    elif frm:
        items["sniff"] = {"ok": False, "detail": f"帧{frm.get('frame_no')}状态{frm.get('status')}，嗅探未过"}
    else:
        items["sniff"] = {"ok": False, "detail": "帧解析记录缺失，嗅探态未落"}

    chk = edges["checksum_row"]
    exp = str((chk or {}).get("expect_hex") or "").strip().lower()
    got = str((chk or {}).get("got_hex") or "").strip().lower()
    if chk and got and exp == got and str(chk.get("status")) != "失败":
        items["checksum"] = {"ok": True, "detail": f"核验{chk.get('chk_no')}摘要一致"}
    elif chk:
        items["checksum"] = {"ok": False, "detail": f"核验{chk.get('chk_no')}摘要不符或状态{chk.get('status')}"}
    else:
        items["checksum"] = {"ok": False, "detail": "校验记录缺失，校验摘要未落"}

    arc = edges["archive_row"]
    if arc and str(arc.get("status")) not in BAD_BOUNDS:
        items["bounds"] = {"ok": True, "detail": f"展档{arc.get('arc_no')}内层未越界"}
    elif arc:
        items["bounds"] = {"ok": False, "detail": f"展档{arc.get('arc_no')}状态{arc.get('status')}，内层越界未闭"}
    else:
        items["bounds"] = {"ok": False, "detail": "归档展开记录缺失，内层越界未裁"}

    missing = [k for k in GATE_ITEMS if not items[k]["ok"]]
    return {
        "rpt_no": rpt_no,
        "anchor": bool(edges["report"]),
        "items": items,
        "missing": missing,
        "missing_zh": [ITEM_ZH[k] for k in missing],
        "complete": bool(edges["report"]) and not missing,
    }


def stamp_status(rpt_no: str) -> dict[str, Any]:
    """盖章工作台单键查询：齐套状态 + 现行结局（缺项锁 / 齐套可盖 / 已盖章）。"""
    with connect() as conn:
        comp = completeness(conn, rpt_no)
        official = 0
        if comp["rpt_no"]:
            official = conn.execute(
                "SELECT COUNT(*) AS c FROM release_sign WHERE rpt_no=? AND status IN (?,?)",
                (comp["rpt_no"], *OFFICIAL_STATUSES),
            ).fetchone()["c"]
    comp["official_count"] = int(official)
    if not comp["complete"]:
        comp["verdict"] = VERDICT_GAP
    elif official:
        comp["verdict"] = VERDICT_STAMPED
    else:
        comp["verdict"] = VERDICT_READY
    return comp


def _official_count(conn) -> int:
    return int(conn.execute(
        "SELECT COUNT(*) AS c FROM release_sign WHERE status IN (?,?)", OFFICIAL_STATUSES
    ).fetchone()["c"])


def _begin(conn) -> None:
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")


def stamp(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    """盖章写口：三项缺一整笔打回；串行写入，同键只落一行正式盖章。"""
    data = dict(payload or {})
    rel_no = str(data.get("rel_no") or "").strip()
    rpt_no = str(data.get("rpt_no") or "").strip()
    signer = str(data.get("signer") or "").strip()
    seal = str(data.get("seal") or "").strip()
    for key, val in (("rel_no", rel_no), ("rpt_no", rpt_no), ("signer", signer), ("seal", seal)):
        if not val:
            raise StampRejected(f"{key}不能为空")
    conn = connect()
    try:
        _begin(conn)
        try:
            comp = completeness(conn, rpt_no)
            if not comp["complete"]:
                raise StampRejected(
                    "缺项整笔打回：缺" + "、".join(comp["missing_zh"]), comp["missing"])
            dup = conn.execute(
                "SELECT COUNT(*) AS c FROM release_sign WHERE (rel_no=? OR rpt_no=?) AND status IN (?,?)",
                (rel_no, rpt_no, *OFFICIAL_STATUSES),
            ).fetchone()["c"]
            if dup:
                raise StampRejected(f"重复盖章拒因：{rel_no}/{rpt_no} 已有正式盖章在册")
            ts = now_iso()
            cur = conn.execute(
                "INSERT INTO release_sign(rel_no, rpt_no, signer, seal, status, note, actor, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (rel_no, rpt_no, signer, seal, "已签发",
                 str(data.get("note") or "齐套盖章"), actor or "system", ts, ts),
            )
            item_id = int(cur.lastrowid)
            conn.execute("COMMIT")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            raise StampRejected(f"重复盖章拒因：{rel_no}/{rpt_no} 已有正式盖章在册")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    audit("release_sign", item_id, "stamp", "齐套盖章写入", actor or "system")
    with connect() as conn:
        row = conn.execute("SELECT * FROM release_sign WHERE id=?", (item_id,)).fetchone()
    if not row:
        raise ValueError("写入后读取失败")
    return dict(row)


def approve_item(item_id: int, status: str, actor: str) -> dict[str, Any]:
    """既有盖章行翻正式：同样过齐套门与串行护栏。"""
    if status not in OFFICIAL_STATUSES:
        raise ValueError("非盖章状态")
    conn = connect()
    try:
        _begin(conn)
        try:
            row = _row(conn, "SELECT * FROM release_sign WHERE id=?", (item_id,))
            if not row:
                raise ValueError("记录不存在")
            comp = completeness(conn, str(row.get("rpt_no") or ""))
            if not comp["complete"]:
                raise StampRejected(
                    "缺项整笔打回：缺" + "、".join(comp["missing_zh"]), comp["missing"])
            dup = conn.execute(
                "SELECT COUNT(*) AS c FROM release_sign"
                " WHERE id<>? AND (rel_no=? OR rpt_no=?) AND status IN (?,?)",
                (item_id, row.get("rel_no"), row.get("rpt_no"), *OFFICIAL_STATUSES),
            ).fetchone()["c"]
            if dup:
                raise StampRejected("重复盖章拒因：同键已有正式盖章在册")
            conn.execute(
                "UPDATE release_sign SET status=?, updated_at=? WHERE id=?",
                (status, now_iso(), item_id),
            )
            conn.execute("COMMIT")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            raise StampRejected("重复盖章拒因：同键已有正式盖章在册")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    audit("release_sign", item_id, "stamp", "齐套翻正 " + status, actor or "system")
    with connect() as conn:
        row = conn.execute("SELECT * FROM release_sign WHERE id=?", (item_id,)).fetchone()
    if not row:
        raise ValueError("记录不存在")
    return dict(row)


def stamp_board() -> dict[str, Any]:
    """四面同显的齐套面板：入库列表 / 校验详情 / 归档进度卡片 / 盖章工作台 / 对抗回看共读。"""
    with connect() as conn:
        keys = [r["rpt_no"] for r in conn.execute(
            "SELECT rpt_no FROM fight_report UNION SELECT rpt_no FROM release_sign ORDER BY 1"
        ).fetchall()]
        rows = []
        for key in keys:
            comp = completeness(conn, key)
            official = conn.execute(
                "SELECT COUNT(*) AS c FROM release_sign WHERE rpt_no=? AND status IN (?,?)",
                (key, *OFFICIAL_STATUSES),
            ).fetchone()["c"]
            comp["official_count"] = int(official)
            if not comp["complete"]:
                comp["verdict"] = VERDICT_GAP
            elif official:
                comp["verdict"] = VERDICT_STAMPED
            else:
                comp["verdict"] = VERDICT_READY
            rows.append(comp)
        official_total = _official_count(conn)
    return {
        "keys": rows,
        "official_total": official_total,
        "gap_count": sum(1 for k in rows if k["verdict"] == VERDICT_GAP),
        "budget_ms": WATERFALL_BUDGET_MS,
        "note": "同一键仅一种现行结局；缺项徽与齐套可盖徽不并写。",
    }


def reconcile() -> dict[str, Any]:
    """账实对账：嗅探态 / 校验边 / 越界边 / 盖章主行四面齐套一致；影子盖章不得当正式。"""
    with connect() as conn:
        keys = [r["rpt_no"] for r in conn.execute(
            "SELECT rpt_no FROM fight_report UNION SELECT rpt_no FROM release_sign ORDER BY 1"
        ).fetchall()]
        edge_ok = {"sniff": 0, "checksum": 0, "bounds": 0}
        comps = {}
        for key in keys:
            comp = completeness(conn, key)
            comps[key] = comp
            for item in GATE_ITEMS:
                if comp["items"][item]["ok"]:
                    edge_ok[item] += 1
        officials = [dict(r) for r in conn.execute(
            "SELECT * FROM release_sign WHERE status IN (?,?) ORDER BY id", OFFICIAL_STATUSES
        ).fetchall()]
        shadow = []
        for r in officials:
            comp = comps.get(str(r.get("rpt_no"))) or completeness(conn, str(r.get("rpt_no") or ""))
            if not comp["complete"]:
                shadow.append({
                    "rel_no": r.get("rel_no"), "rpt_no": r.get("rpt_no"),
                    "missing": comp["missing_zh"],
                })
    consistent = not shadow
    return {
        "key_count": len(keys),
        "edges": edge_ok,
        "official_count": len(officials),
        "shadow_count": len(shadow),
        "shadow": shadow,
        "consistent": consistent,
        "verdict": "账实齐套一致" if consistent else "账实不符：缺项影子盖章在册",
    }


def waterfall() -> dict[str, Any]:
    """盖章工作台首屏瀑布：分段计时，对照值班预算。"""
    stages: list[dict[str, Any]] = []

    def _stage(name: str, fn) -> None:
        t0 = time.perf_counter()
        fn()
        stages.append({"name": name, "ms": round((time.perf_counter() - t0) * 1000, 2)})

    t_all = time.perf_counter()
    with connect() as conn:
        _stage("会话核验", lambda: conn.execute("SELECT COUNT(*) AS c FROM users").fetchone())
        _stage("在仓列表", lambda: conn.execute(
            "SELECT * FROM release_sign ORDER BY id DESC LIMIT 200").fetchall())
        _stage("工序汇总", lambda: conn.execute(
            "SELECT status, COUNT(*) AS c FROM release_sign GROUP BY status").fetchall())
    _stage("齐套门面板", stamp_board)
    from services.mal_gate import triage
    _stage("阻断队列", triage)
    total = round((time.perf_counter() - t_all) * 1000, 2)
    within = total <= WATERFALL_BUDGET_MS
    return {
        "stages": stages,
        "total_ms": total,
        "budget_ms": WATERFALL_BUDGET_MS,
        "within_budget": within,
        "verdict": "瀑布在预算内" if within else "瀑布超预算",
    }
