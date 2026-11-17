# 事故诊断包断点续传与因果链分析服务

值班工程师接收事故诊断包的上传网页：网络断开可续传，交接时只能下载校验通过的完整文件；
对已发布的 ZIP 诊断包可按 `trace_id` 查看跨节点事件的因果链与错误首发。

## 功能

- 浏览器创建任务时提交 **文件大小 + SHA-256**，按 **1 MiB** 分块上传
- 重开页面可查看各任务 **已收/缺失分块** 并补齐（断点续传）
- 相同分块同内容重传 **幂等去重**；异内容 **拒绝并保留原块**（409）
- 提交完成时服务端核对 **分块齐全、总大小、整体 SHA-256**，通过才发布下载
- 缺块可补传；摘要不符 **拒绝发布** 并提示重新创建任务
- 多进程并发上传/提交、磁盘写失败、进程重启均不会发布残缺文件或产生两份成品
- 已发布的包重启后仍可下载
- **追踪分析**：网页选择已发布的 ZIP 与 `trace_id`，按 `parent_id` 展示因果链，
  标出每条错误分支上最早的 `status=error` 事件

## 追踪分析规则

- 分析前按任务登记的 **大小 + SHA-256** 核验成品，并解析**同一份字节流**：
  先落到私有快照、边读边哈希，解析前后再次核对文件身份（inode/大小/mtime）。
  核验到 **文件在解析间变化**、ZIP 损坏（含 CRC 错误）或 **累计解压超过 32 MiB**
  （按声明大小与实际解压字节双重限制）时，接口返回错误，**不返回任何部分结果**。
  单份成品超过 512 MiB 时同样拒绝分析（避免把超大文件复制到临时快照）。
- 只读取 `.jsonl` / `.ndjson` 条目；每条记录必须含 `trace_id`、`event_id`、
  `parent_id`、`node`、`time`、`status`，其余字段原样展示。
- **重复 event_id**：内容（六个核心字段 + 其余字段）完全相同才合并并计数；
  内容不同则返回 409 `conflicting_event_ids`，拒绝查询。
- **父子成环**（含自指）返回 409 `parent_cycle`，拒绝查询。
- **时钟偏移**：`time` 只按原样展示，绝不用于跨节点排序；最早错误由父子因果关系确定。
- **互不依赖的错误分支**：各自标出分支上最早错误，并明确说明不能判定唯一首发。
- **缺父事件**：该事件仍展示，但标明 `path_complete=false`，结论整体标记为不完整。

## 快速开始

### Docker Compose

```bash
docker compose up --build
# 打开 http://localhost:8000
```

容器内以 `--workers 2` 运行两个服务进程，共享挂载卷中的 SQLite 与数据目录。

### 本地开发

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
DATA_DIR=data .venv/bin/uvicorn app.main:app --port 8000
# 打开 http://localhost:8000
```

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/tasks` | 创建任务 `{filename, size, sha256}`，返回 `task_id` 与分块参数 |
| GET | `/api/tasks` | 任务列表（状态、已收分块数） |
| GET | `/api/tasks/{id}` | 任务详情：`received_chunks` / `missing_chunks` / `state` |
| PUT | `/api/tasks/{id}/chunks/{i}` | 上传第 i 块（1 MiB，最后一块按实际大小）。同内容重传返回 `deduplicated:true`；异内容 409 |
| POST | `/api/tasks/{id}/finalize` | 核对分块+大小+摘要，通过则发布；缺块返回 409+`missing_chunks`；摘要不符标记 `failed` |
| GET | `/api/tasks/{id}/download` | 下载已发布的包（未发布返回 409） |
| GET | `/api/tasks/{id}/traces` | 核验成品后列出包内 `trace_id`（事件数、错误数、冲突/成环标记） |
| GET | `/api/tasks/{id}/traces/{trace_id}` | 因果链分析结果（树、各分支最早错误、完整性） |

任务状态机：`uploading` → `published`（终态）/ `failed`（终态，摘要不符）。

分析接口失败时返回平铺错误体，例如
`{"error":"artifact_changed","detail":"…","partial":false}`；`partial` 恒为 `false`。

因果链结果关键字段：`status`（`unique` / `multiple_independent_branches` /
`incomplete` / `no_errors`）、`conclusion`、`complete`、`missing_parents`、
`first_errors[]`、`unique_first_error`、`root_ids[]`，以及按深度排序的扁平
`events[]`（每个事件含 `depth`、`error`、`branch_first_error`、
`earliest_error_on_path`、`path_complete`、`occurrences`、`children_ids[]`）；
网页按 `children_ids` 在浏览器端还原树形结构。

## 一致性设计

- **分块幂等**：`(task_id, chunk_index)` 主键。先写临时文件 → INSERT 抢主键 → 赢者原子改名落盘；撞主键则比对内容哈希，相同去重、不同 409 保留原块。
- **发布原子性**：成品先在临时目录完整拼装并 fsync，**校验通过后**才 `os.replace` 原子改名到 published 路径；任何时刻 published 路径要么不存在、要么是完整成品。
- **多进程互斥**：finalize 用 per-task `flock` 串行化；SQLite WAL + busy_timeout 处理并发写。两个进程同时提交，只会有一个完成校验-改名-置态，另一个读到已发布直接返回。
- **并发启动**：两个进程同时首次打开新库时会争用 `journal_mode=WAL` 切换；连接先设 `busy_timeout` 并对该 PRAGMA 重试，避免启动期 `database is locked`。
- **崩溃恢复**：状态全在 SQLite（synchronous=FULL）与磁盘。重启后已收分块保留；DB 有记录但文件丢失的块（INSERT 后、改名前崩溃）在 finalize 时被发现并允许补传。
- **磁盘写失败**：改名失败即回滚 DB 记录并返回 500，任务保持 `uploading`，不会产生半成品。
- **分析读取**：`O_NOFOLLOW` 打开成品 → 校验登记大小与 SHA-256（同时写入私有快照）→ 从快照解析 ZIP/JSONL → 再次核对路径上的文件身份；任一步不一致立即失败，不返回部分结果。

## 测试

```bash
.venv/bin/python -m pytest tests/ -v
```

- `tests/test_app.py`（14 项）：完整流程、续传、幂等去重、异内容拒绝、缺块补传、摘要拒绝、磁盘失败注入（chunk 上传 / finalize 两条路径）、重启恢复、空文件、参数校验。
- `tests/test_diagnostics.py`（23 项）：时钟偏移下的分支首发、唯一首发、缺父事件不完整、同内容去重合并、冲突拒绝、成环/自环拒绝、trace 不存在、大小/摘要不符、解析前后文件变化、损坏 ZIP、CRC 错误、32 MiB 声明与实际解压上限、非法 JSONL/记录、未知字段保留、跨 trace 隔离、3000 层深链、未发布/成品丢失。
- `tests/test_live.py`（3 项）：两个 uvicorn 进程并发上传/并发提交同一任务、kill -9 后重启续传、已发布包重启后可下载、跨进程同块并发去重。

## 数据布局（`DATA_DIR`）

```
uploader.db        SQLite（WAL）
chunks/<task>/     已收分块
published/<task>   校验通过后的成品（原子改名出现）
tmp/               临时文件（启动时清理超过 1 小时的残留）
locks/             per-task flock 文件
```
