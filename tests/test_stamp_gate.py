# -*- coding: utf-8 -*-
"""盖章齐套门验收：失败测甲 / 失败测乙 / 争用失败测 / 假绿测 / 齐套压测 / 瀑布预算 / 账实对账。"""
from __future__ import annotations

import threading
from pathlib import Path

import pytest


@pytest.fixture()
def lab(tmp_path, monkeypatch):
    monkeypatch.setenv("MALFRAME_DATA", str(tmp_path / "data"))
    monkeypatch.setenv("LAB_FRONTEND", str(Path(__file__).resolve().parents[1] / "frontend"))
    from seed import seed_data
    seed_data()
    return tmp_path


def _chain(rpt, chk, arc, job, frm, tag, *, digest="ab" * 32, got=None,
           arc_status="已完成", frm_status="正式", chk_status="已完成"):
    """铺一条 样本→帧→解压→归档→核验→报告 链；默认三项齐套。"""
    from db import connect, now_iso
    ts = now_iso()
    with connect() as conn:
        conn.execute(
            "INSERT INTO sample_inbound(sample_tag, blob_kind, size_bytes, fixture_path, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (tag, "原始流", 64.0, "", "正式", "t", "tester", ts, ts))
        conn.execute(
            "INSERT INTO frame_parse(frame_no, sample_tag, magic_hex, payload_len, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (frm, tag, "4d463031", 8.0, frm_status, "t", "tester", ts, ts))
        conn.execute(
            "INSERT INTO inflate_job(job_no, frame_no, algo, ratio, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (job, frm, "zlib", 1.5, "已完成", "t", "tester", ts, ts))
        conn.execute(
            "INSERT INTO archive_expand(arc_no, job_no, inner_count, depth, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (arc, job, 1.0, 1.0, arc_status, "t", "tester", ts, ts))
        conn.execute(
            "INSERT INTO checksum_verify(chk_no, arc_no, algo, expect_hex, got_hex, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (chk, arc, "sha256", digest, got if got is not None else digest, chk_status, "t", "tester", ts, ts))
        conn.execute(
            "INSERT INTO fight_report(rpt_no, chk_no, score, verdict, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (rpt, chk, 99.0, "通过", "已完成", "t", "tester", ts, ts))
        conn.commit()


def _official_count():
    from db import connect
    with connect() as conn:
        return conn.execute(
            "SELECT COUNT(*) AS c FROM release_sign WHERE status IN ('已签发','正式')"
        ).fetchone()["c"]


def _rel_rows():
    from db import connect
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM release_sign").fetchall()]


# ---------- 失败测甲：盖章主行已落而嗅探或校验或越界仍缺 ----------

@pytest.mark.parametrize("gap", ["sniff", "checksum", "bounds"])
def test_a_gap_stamp_rejected_and_no_row(lab, gap):
    from services import stamp_gate
    kw = {}
    if gap == "sniff":
        kw["frm_status"] = "坏魔数"
    elif gap == "checksum":
        kw["got"] = "00" * 32  # 期望≠实际，校验摘要缺
    else:
        kw["arc_status"] = "越界"
    _chain("RPT-GAP", "CHK-GAP", "ARC-GAP", "INF-GAP", "FRM-GAP", "SMP-GAP", **kw)
    before = _official_count()
    with pytest.raises(stamp_gate.StampRejected) as ei:
        stamp_gate.stamp({"rel_no": "REL-GAP", "rpt_no": "RPT-GAP", "signer": "甲", "seal": "S1"}, "tester")
    assert "整笔打回" in str(ei.value)
    assert gap in ei.value.missing
    assert _official_count() == before  # 正式计数不偏
    assert not [r for r in _rel_rows() if r["rel_no"] == "REL-GAP"]  # 不落任何盖章行


def test_a_generic_release_write_also_gated(lab):
    """旁路写口（本工序写入/翻正）同样过门，缺项不得落正式行。"""
    from services import releases_svc
    _chain("RPT-G2", "CHK-G2", "ARC-G2", "INF-G2", "FRM-G2", "SMP-G2", got="00" * 32)
    with pytest.raises(ValueError, match="整笔打回"):
        releases_svc.create_item(
            {"rel_no": "REL-G2", "rpt_no": "RPT-G2", "signer": "甲", "seal": "S", "status": "已签发"}, "tester")
    draft = releases_svc.create_item(
        {"rel_no": "REL-G3", "rpt_no": "RPT-G2", "signer": "甲", "seal": "S", "status": "草稿"}, "tester")
    with pytest.raises(ValueError, match="整笔打回"):
        releases_svc.update_status(draft["id"], "已签发", "tester")
    assert _official_count() == 0


# ---------- 失败测乙：对抗回看把缺口盖章渲成可出仓齐套灯 ----------

def test_b_review_never_greens_a_gap(lab):
    from services import stamp_gate
    from services.mal_gate import triage
    _chain("RPT-B1", "CHK-B1", "ARC-B1", "INF-B1", "FRM-B1", "SMP-B1", arc_status="越界")
    board = stamp_gate.stamp_board()
    key = [k for k in board["keys"] if k["rpt_no"] == "RPT-B1"][0]
    assert key["verdict"] == "缺项锁"  # 回看侧与工作台共读一种现行结局
    assert key["verdict"] != "齐套可盖"
    t = triage()
    locks = [i for i in t["items"] if i["kind"] == "缺项锁" and i["ref"] == "RPT-B1"]
    assert locks and "内层越界" in locks[0]["text"]


def test_b_workbench_and_review_share_one_verdict(lab):
    """同一键在盖章工作台与对抗回看只能有一种现行结局。"""
    from services import stamp_gate
    _chain("RPT-B2", "CHK-B2", "ARC-B2", "INF-B2", "FRM-B2", "SMP-B2")
    one = stamp_gate.stamp_status("RPT-B2")
    board = stamp_gate.stamp_board()
    other = [k for k in board["keys"] if k["rpt_no"] == "RPT-B2"][0]
    assert one["verdict"] == other["verdict"] == "齐套可盖"
    # 齐套后落章 → 两侧同翻已盖章，缺项徽不再出现
    stamp_gate.stamp({"rel_no": "REL-B2", "rpt_no": "RPT-B2", "signer": "甲", "seal": "S"}, "tester")
    assert stamp_gate.stamp_status("RPT-B2")["verdict"] == "已盖章"
    board2 = stamp_gate.stamp_board()
    assert [k for k in board2["keys"] if k["rpt_no"] == "RPT-B2"][0]["verdict"] == "已盖章"


# ---------- 争用失败测：同样本双岗抢盖章 ----------

def test_contention_double_post_serializes(lab):
    from services import stamp_gate
    _chain("RPT-C1", "CHK-C1", "ARC-C1", "INF-C1", "FRM-C1", "SMP-C1")
    outcomes = []

    def hit(rel):
        try:
            stamp_gate.stamp({"rel_no": rel, "rpt_no": "RPT-C1", "signer": "岗", "seal": "S"}, "tester")
            outcomes.append("ok")
        except stamp_gate.StampRejected:
            outcomes.append("rejected")

    threads = [threading.Thread(target=hit, args=(f"REL-C1-{i}",)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("ok") == 1  # 双岗同点只落一行
    assert outcomes.count("rejected") == 7
    assert _official_count() == 1  # 正式计数不偏


def test_contention_same_rel_no_same_key(lab):
    from services import stamp_gate
    _chain("RPT-C2", "CHK-C2", "ARC-C2", "INF-C2", "FRM-C2", "SMP-C2")
    outcomes = []

    def hit():
        try:
            stamp_gate.stamp({"rel_no": "REL-C2", "rpt_no": "RPT-C2", "signer": "岗", "seal": "S"}, "tester")
            outcomes.append("ok")
        except stamp_gate.StampRejected:
            outcomes.append("rejected")

    ts = [threading.Thread(target=hit) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert outcomes.count("ok") == 1
    assert _official_count() == 1


# ---------- 假绿测：入库列表 / 校验详情 / 归档进度卡片 / 盖章工作台四面同显 ----------

def test_four_surfaces_read_one_board(lab):
    """四面共读同一面板：缺项键在入库/校验/归档/盖章四处结论一致，不得假绿。"""
    from services import stamp_gate
    _chain("RPT-F1", "CHK-F1", "ARC-F1", "INF-F1", "FRM-F1", "SMP-F1", got="11" * 32)
    board = stamp_gate.stamp_board()
    key = [k for k in board["keys"] if k["rpt_no"] == "RPT-F1"][0]
    assert key["verdict"] == "缺项锁"
    assert key["items"]["checksum"]["ok"] is False
    # 单键查询（盖章工作台首屏）与面板（其余三面）同一结论
    assert stamp_gate.stamp_status("RPT-F1")["verdict"] == key["verdict"]
    # 徽不并写：缺项键不同时携带齐套可盖结局
    assert not (key["verdict"] == "缺项锁" and key["complete"])


# ---------- 齐套链路持续压测：零失败 ----------

def test_chain_stress_zero_failure(lab):
    from services import stamp_gate
    rounds = 30
    for i in range(rounds):
        tag = f"RPT-S{i}"
        _chain(tag, f"CHK-S{i}", f"ARC-S{i}", f"INF-S{i}", f"FRM-S{i}", f"SMP-S{i}")
        item = stamp_gate.stamp(
            {"rel_no": f"REL-S{i}", "rpt_no": tag, "signer": "压测", "seal": f"SEAL-{i}"}, "tester")
        assert item["status"] == "已签发"
    assert _official_count() == rounds
    # 压测中夹带缺项键：每笔都必须整笔打回
    for i in range(10):
        _chain(f"RPT-X{i}", f"CHK-X{i}", f"ARC-X{i}", f"INF-X{i}", f"FRM-X{i}", f"SMP-X{i}",
               arc_status="越界")
        with pytest.raises(stamp_gate.StampRejected):
            stamp_gate.stamp({"rel_no": f"REL-X{i}", "rpt_no": f"RPT-X{i}", "signer": "压", "seal": "S"}, "tester")
    assert _official_count() == rounds  # 缺项笔笔打回，正式计数不偏
    rec = stamp_gate.reconcile()
    assert rec["consistent"] and rec["shadow_count"] == 0


def test_stress_concurrent_distinct_keys(lab):
    from services import stamp_gate
    fails = []

    def hit(i):
        tag = f"RPT-P{i}"
        try:
            _chain(tag, f"CHK-P{i}", f"ARC-P{i}", f"INF-P{i}", f"FRM-P{i}", f"SMP-P{i}")
            stamp_gate.stamp({"rel_no": f"REL-P{i}", "rpt_no": tag, "signer": "岗", "seal": "S"}, "tester")
        except Exception as exc:  # noqa: BLE001
            fails.append(str(exc))

    threads = [threading.Thread(target=hit, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert fails == []  # 齐套并发零失败
    assert _official_count() == 12


# ---------- 首屏瀑布：压在值班预算内 ----------

def test_waterfall_within_budget(lab):
    from services import stamp_gate
    wf = stamp_gate.waterfall()
    assert wf["within_budget"], f"瀑布超预算: {wf['total_ms']}ms > {wf['budget_ms']}ms"
    assert wf["total_ms"] <= wf["budget_ms"]
    assert {s["name"] for s in wf["stages"]} >= {"在仓列表", "工序汇总", "齐套门面板", "阻断队列"}


# ---------- 账实对账：页上齐套一致，影子盖章不得当正式 ----------

def test_reconcile_counts_and_shadow(lab):
    from services import stamp_gate
    _chain("RPT-R1", "CHK-R1", "ARC-R1", "INF-R1", "FRM-R1", "SMP-R1")
    _chain("RPT-R2", "CHK-R2", "ARC-R2", "INF-R2", "FRM-R2", "SMP-R2", got="22" * 32)
    stamp_gate.stamp({"rel_no": "REL-R1", "rpt_no": "RPT-R1", "signer": "甲", "seal": "S"}, "tester")
    rec = stamp_gate.reconcile()
    assert rec["official_count"] == 1
    assert rec["shadow_count"] == 0
    assert rec["consistent"]
    assert rec["edges"]["checksum"] >= 1  # 校验边齐套数如实
    # 手工塞一行缺项影子盖章 → 对账必须翻红
    from db import connect, now_iso
    ts = now_iso()
    with connect() as conn:
        conn.execute(
            "INSERT INTO release_sign(rel_no, rpt_no, signer, seal, status, note, actor, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ("REL-SHADOW", "RPT-R2", "乙", "S", "正式", "影子", "tester", ts, ts))
        conn.commit()
    rec2 = stamp_gate.reconcile()
    assert rec2["shadow_count"] == 1
    assert not rec2["consistent"]
    assert rec2["verdict"].startswith("账实不符")


# ---------- HTTP 端到端：盖章请求缺项整笔打回 ----------

def _client(lab):
    from main import create_app
    app = create_app()
    app.config["TESTING"] = True
    c = app.test_client()
    r = c.post("/api/login", json={"username": "admin", "password": "admin123"})
    assert r.status_code == 200
    return c


def test_http_stamp_gap_rejected_409(lab):
    _chain("RPT-H1", "CHK-H1", "ARC-H1", "INF-H1", "FRM-H1", "SMP-H1", got="33" * 32)
    c = _client(lab)
    r = c.post("/api/gate/stamp", json={"rel_no": "REL-H1", "rpt_no": "RPT-H1", "signer": "甲", "seal": "S"})
    assert r.status_code == 409
    body = r.get_json()
    assert body["rejected"] is True
    assert "整笔打回" in body["error"]
    assert "checksum" in body["missing"]
    assert _official_count() == 0


def test_http_stamp_complete_then_dup_409(lab):
    _chain("RPT-H2", "CHK-H2", "ARC-H2", "INF-H2", "FRM-H2", "SMP-H2")
    c = _client(lab)
    r1 = c.post("/api/gate/stamp", json={"rel_no": "REL-H2", "rpt_no": "RPT-H2", "signer": "甲", "seal": "S"})
    assert r1.status_code == 200
    r2 = c.post("/api/gate/stamp", json={"rel_no": "REL-H2B", "rpt_no": "RPT-H2", "signer": "乙", "seal": "S"})
    assert r2.status_code == 409  # 同键重盖打回
    assert _official_count() == 1
    b = c.get("/api/gate/stamp_board").get_json()
    assert [k for k in b["keys"] if k["rpt_no"] == "RPT-H2"][0]["verdict"] == "已盖章"
    rec = c.get("/api/gate/reconcile").get_json()
    assert rec["consistent"] and rec["official_count"] == 1
    wf = c.get("/api/gate/waterfall").get_json()
    assert wf["within_budget"]


def test_http_observer_cannot_stamp(lab):
    _chain("RPT-H3", "CHK-H3", "ARC-H3", "INF-H3", "FRM-H3", "SMP-H3")
    from main import create_app
    app = create_app()
    app.config["TESTING"] = True
    c = app.test_client()
    c.post("/api/login", json={"username": "observer", "password": "admin123"})
    r = c.post("/api/gate/stamp", json={"rel_no": "REL-H3", "rpt_no": "RPT-H3", "signer": "甲", "seal": "S"})
    assert r.status_code == 403
    assert _official_count() == 0
