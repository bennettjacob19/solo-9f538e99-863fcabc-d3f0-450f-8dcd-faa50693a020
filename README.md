# 冷卷 Merkle 恢复台（Flask）

日志热卷损坏后的分批恢复服务：封存时只留有原始 Merkle 根，冷库里的正文与
路径证明分批发回。服务按 Merkle 包含证明逐个子树开放下载，无需等整卷到齐。

## 目录

```
app/
  merkle.py     SHA-256 Merkle 原语：叶子/内部节点域分离哈希、子树证明验证
  store.py      持久化层：SQLite（摘要/正文配对/锚点/计数器）+ 崩溃安全的正文文件
  web.py        Flask 路由（页面、初始化、补片、证明、下载、重置）
  templates/    恢复页面
samples/
  generate_sample.py  生成确定性样例卷、子树证明与分批清单
  drive_sample.py     真实 HTTP 驱动：两种到达顺序 + 混合批次 + 篡改修复
tests/
  selftest.py   纯函数 / 存储语义 / 崩溃一致性 / Flask 端到端 / 重启持久化（127 项）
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
   - 未验证片可重传：新正文先写成带令牌的暂存文件（fsync + 原子改名），
     再与叶子/祖先摘要、锚点状态、计数器在**同一个 SQLite 事务**里提交；
     提交成功才替换已提交的正文配对，失败则整单回滚、暂存文件丢弃；
   - 上传路径**从不回读已存正文**，叶子摘要直接由入站字节计算。
3. `POST /proofs` 另传子树摘要 + 路径证明：
   - 路径折叠不等于根 → 标记 `proof_invalid`，对应整片范围在页面标红；
   - 证明有效但摘要与当前正文不符 → `body_mismatch`，同样标红范围，
     重传正确的未验证片后自动翻为 `verified`；
   - 证明有效且正文未齐 → `pending`，到齐即自动验证；
   - 比对用的是**与正文一同提交的摘要**：失败补传的摘要已被回滚，
     绝不会被后续补证或其它提交“捎带”生效。
4. 只有某片处于 `verified` 子树内时 `GET /download/<i>` 才开放，
   按子树粒度放行，不等整卷。

## 读取预算与实读计数

- 每补一片，向上折叠时每层只读取**一个**兄弟摘要，因此每片计数读取
  ≤ h 条（h=树高），优于题面“最多 4h 条”的上限；页面与 `/snapshot`
  同时显示预算 4h、最近一片实读、累计实读与**正文回读（恒为 0）**。
- 计数只覆盖写路径上的摘要表读取（`_get_digest` 命中才计数）；
  页面渲染用批量查询，不占用写预算。
- 计数器持久化在 SQLite，重启后保留。

## 持久化、崩溃一致性与重启

- `bodies/NNNNNNNN.<token>.bin`：正文文件；`recovery.db`：摘要、
  正文配对（`bodies` 表：片号 → 文件名）、锚点、计数器。
- 补传 = 两段式：① 正文写临时文件、fsync、原子改名为唯一新文件；
  ② 单个事务提交 `bodies` 配对 + 摘要 + 锚点 + 计数器。
  已提交状态因此永远自洽——提交指向的文件就是摘要对应的字节：
  - **提交前退出 / 存盘报错**：暂存文件是无人引用的孤儿。首次补传的片
    仍显示缺片；重传的片保留上次提交的正文。孤儿由重启恢复回收
    （只按文件名比对，**不回读正文**）。
  - **提交报错但服务没退出**：事务立即回滚，后续补证或任何提交都不可能
    让这次失败的补传生效；连接可继续正常使用。
  - **提交成功但回执没送到**：配对与文件均已落盘，重启后保留新版正文。
- 计数器只在所属事务提交后才发布，恢复页与 `/snapshot` 的片况、
  补传计数一律以已提交结果为准。
- 重启恢复：已验证/待验证片、pending/异常锚点、计数器全部保留；
  已提交但文件被外部删除的片回滚为缺片、覆盖它的锚点降级为
  `pending`（不伪造已验证状态），重传该片即可恢复。
- 旧版数据卷（`bodies/NNNNNNNN.bin`、无 `bodies` 表）首次启动自动收养：
  有已提交摘要的固定名文件登记为当前正文；无摘要的遗留文件按孤儿回收。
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
- 旧卷里“正文已落盘但摘要未提交”的遗留文件无法在不回读正文的前提下
  辨认内容，一律按缺片处理并回收文件；旧卷里“新正文配旧摘要”的既成
  污染同理无法自动识别，只能按已提交摘要继续（重传该片可修复）。
- 机器掉电（区别于进程退出）的持久性依赖文件系统：`synchronous=NORMAL`
  + WAL 保证一致性，正文文件 fsync 后才提交，但不抗存储介质谎报。
