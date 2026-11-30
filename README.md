# 冷卷 Merkle 恢复台（Flask）

日志热卷损坏后的分批恢复服务：封存时只留有原始 Merkle 根，冷库里的正文与
路径证明分批发回。服务按 Merkle 包含证明逐个子树开放下载，无需等整卷到齐。

## 目录

```
app/
  merkle.py     SHA-256 Merkle 原语：叶子/内部节点域分离哈希、子树证明验证
  store.py      持久化层：SQLite（摘要/锚点/计数器）+ 只写正文文件
  web.py        Flask 路由（页面、初始化、补片、证明、下载、重置）
  templates/    恢复页面
samples/
  generate_sample.py  生成确定性样例卷、子树证明与分批清单
  drive_sample.py     真实 HTTP 驱动：两种到达顺序 + 混合批次 + 篡改修复
tests/
  selftest.py   纯函数 / 存储语义 / 拒收不覆盖 / 旧卷迁移 / Flask 端到端 /
                重启持久化（118 项）
Dockerfile, docker-compose.yml, requirements.txt
```

## Merkle 约定

- 叶子（0 层）：`SHA256(0x00 || chunk)`；内部节点：`SHA256(0x01 || left || right)`，
  域分隔前缀保证两类摘要不可互混。
- `k` 层节点覆盖连续 `2^k` 片；父节点 `(k+1, j//2)`，兄弟 `(k, j^1)`。
- 子树证明 = 自底向上的兄弟摘要列表，长度恰为 `h - subtree_level`，
  折叠结果与封存根做恒定时间比较。
- 片数范围 2～4096 且必须为 2 的幂（h ∈ [1, 12]）。

## 生命周期与安全规则

1. `/init` 用原根与片数封存任务；之后不可重复封存（重置除外）。
2. `POST /chunks` 按原编号补正文：
   - 已验证片返回 **409，不可覆盖**；
   - 未验证片可重传，旧正文被原子替换，其祖先摘要先失效再重算；
   - 上传路径**从不回读已存正文**，叶子摘要直接由入站字节计算。
3. `POST /proofs` 另传子树摘要 + 路径证明：
   - 路径折叠不等于根 → **拒收（HTTP 400）**，绝不写为该子树的锚点：
     已有有效证明时原证明原样保留，补齐或重传的正文仍按原有效证明核验；
     该子树从没收到过有效证明时才标 `proof_invalid`，整片范围页面标红。
   - 每次拒收只更新该子树的“最近拒收”栏（拒收摘要、路径、时间、累计次数），
     恢复页与 `/snapshot` 同时展示正文核验结果（已接受摘要 + 锚点状态）
     与最近一次被拒收的证明摘要。
   - **只有该子树收到能折回封存根的有效证明才清除拒收提示**——即使正文仍
     缺片（`pending`）或不匹配（`body_mismatch`）；补片/修片本身不清提示。
   - 证明有效但摘要与当前正文不符 → `body_mismatch`，同样标红范围，
     重传正确的未验证片后自动翻为 `verified`；
   - 证明有效且正文未齐 → `pending`，到齐即自动验证。
4. 只有某片处于 `verified` 子树内时 `GET /download/<i>` 才开放，
   按子树粒度放行，不等整卷；已验证片的补传一律 409，拒收错传证明也不会
   改变这一保护。

## 读取预算与实读计数

- 每补一片，向上折叠时每层只读取**一个**兄弟摘要，因此每片计数读取
  ≤ h 条（h=树高），优于题面“最多 4h 条”的上限；页面与 `/snapshot`
  同时显示预算 4h、最近一片实读、累计实读与**正文回读（恒为 0）**。
- 计数只覆盖写路径上的摘要表读取（`_get_digest` 命中才计数）；
  页面渲染用批量查询，不占用写预算。
- 计数器持久化在 SQLite，重启后保留。

## 持久化与重启

- `bodies/NNNNNNNN.bin`：正文，原子替换；`recovery.db`：摘要、锚点、计数器。
- 重启后已验证 / 待验证片、pending/异常锚点、**拒收提示（最近拒收摘要与次数）**、
  计数器全部保留，可继续补传。
- 旧版 SQLite 数据卷（无 `rejected_*` 列）启动时自动 `ALTER TABLE` 迁移并回填：
  旧的 `proof_invalid` 锚点会补成“最近拒收”记录，核验结果不丢。
- 部署固定 **1 个 worker + 多线程**（内存连接与精确计数依赖单进程），
  所有变更在同一把锁内完成。

## 本地运行（无 Docker）

```bash
pip install -r requirements.txt
export RECOVERY_DATA=./data PORT=8080
python -m app.web
# 或 gunicorn --workers 1 --threads 8 'app.web:create_app()'
```

## docker compose

```bash
docker compose up --build
# 打开 http://localhost:8080 ；状态在命名卷 recovery-data 中持久保留
```

## 样例与试跑

```bash
# 1) 生成 16 片样例卷（4 个 4 片子树、4 个批次）
python samples/generate_sample.py --leaves 16 --subtree-level 2 \
    --batches 4 --out sample_data

# 2) 服务已在 :8080 后，分别跑两种到达顺序
python samples/drive_sample.py --mode bodies-first
python samples/drive_sample.py --mode proofs-first
python samples/drive_sample.py --mode mixed --tamper   # 含篡改-修复演示

# 2b) 错传证明恢复演练（两阶段，中间重启服务/容器，沿用同一数据卷）
python samples/drive_sample.py --mode misroute --phase 1   # 错传→拒收→下载保护
#   docker compose restart recovery   （或重启本地进程；数据卷不变）
python samples/drive_sample.py --mode misroute --phase 2   # 状态保留→有效证明清提示

# 3) 自测（不依赖网络服务）
python -m tests.selftest
```

驱动脚本最终会逐片下载并与封存样例逐字节比对，并验证已验证片覆盖被 409 拒绝。

## 已知边界与余项

- 定位为受信内网运维台：无鉴权/TLS，`RECOVERY_SECRET` 仅用于 flash 签名，
  生产需置于反代与访问控制之后。
- 子树范围限定为 2 的幂且与树网格对齐（Merkle 子树的自然形状）。
- 上传体上限 64 MiB（`MAX_CONTENT_LENGTH`）。
- 单 worker 设计：水平扩容需把计数/连接外置，当前版本未做。
