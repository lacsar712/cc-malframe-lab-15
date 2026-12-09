# cc-malframe-lab

畸形字节流对抗编解码台（系统与存储垂类）基线脚手架。

- 栈：Flask 3.0.3 + Waitress + 多页 HTML + SQLite
- 登录：admin / admin123
- 端口：15000
- 主链：样本入库 → 魔数帧解析 → 压缩解压 → 归档展开 → 校验核验 → 对抗报告 → 放行签发

## 盖章齐套门

嗅探态、校验摘要、内层越界三项缺一，盖章请求整笔打回（409，不落行）。

- 写口：`POST /api/gate/stamp`（齐套才落 `已签发`）；`POST /api/releases` 及翻正到正式态同样过门。
- 串行：`BEGIN IMMEDIATE` + 正式态部分唯一索引，双岗同点同键只落一行，正式计数不偏。
- 面板：`GET /api/gate/stamp_board` / `stamp_status?rpt_no=` —— 入库列表、校验详情、归档进度卡片、盖章工作台、对抗回看五面共读，同一键仅一种现行结局（缺项锁 / 齐套可盖 / 已盖章），缺项徽与齐套可盖徽不并写。
- 对账：`GET /api/gate/reconcile` —— 缺项影子盖章不计正式，对不上即红。
- 瀑布：`GET /api/gate/waterfall` —— 盖章工作台首屏分段计时，值班预算 1500ms。
- 验收：`pytest tests/test_stamp_gate.py`（失败测甲/乙、双岗争用、四面假绿、齐套压测零失败、瀑布预算、账实对账）。

```powershell
cd claude-workspace/cc-malframe-lab
docker compose up -d --build
```

自检：

```powershell
python ../scripts/_baseline_thickness.py cc-malframe-lab
python ../scripts/_smoke_lab_access.py --dir .
```
