# Agentic SOC Assistant

面向政府服务平台、企业与 SOC 告警研判场景的 Agentic Workflow 样板项目。项目使用 LangGraph 编排告警分析流程，通过 MCP 暴露资产、漏洞、CISA KEV、日志和 SOP 检索工具，并基于 RAG 证据检索生成带引用的研判报告。当前版本为 `0.3.0`。

这个仓库的重点不是做一个只停留在对话层的聊天机器人，而是把安全运营中常见的告警 triage 流程拆成可测试、可替换、可接入真实系统的工程模块。

## 在线交互工作台

公开作品页：<https://haveyouself.fun/agentic-soc/>

工作台使用 App Store 式事件目录和结构化结果页，支持选择防御性 Playbook、配置模型组合、查看独立专家答复与最终会签，并按“核心结论、关键依据、风险与未知、建议动作、下一步、决策摘要”展示结果。决策摘要只呈现可审查输入、证据缺口、风险优先级与行动排序理由，不输出模型私有思维链。

该网页是独立的 WordPress 多模型演示层，通过站点服务端代理调用已配置模型；它不直接运行本仓库的 FastAPI、MCP 或 LangGraph 服务。两者共享证据门控、只读分析、人工审批和不虚构工具执行的工程原则，但运行时、接口和本地记忆彼此独立。

## 项目定位

- 告警研判流程：告警标准化、受限工具规划、上下文收集、证据审查、审批门禁、报告生成。
- SOC 工具接入：通过 MCP Server 暴露资产查询、漏洞清单、CISA KEV、日志检索和 SOP 检索五类只读工具。
- 公开情报同步：通过 `sync-intel` 从 CISA 官方 HTTPS 源生成带目录版本、抓取时间和完整源文件 SHA-256 的离线快照，研判阶段不临时联网。
- 本地模型接入：可选 Ollama/vLLM 等 OpenAI-compatible endpoint，结构化输出非法或服务失败时显式降级到规则引擎。
- 证据约束：结论绑定 Evidence ID 与 Tool Execution ID；SOP 仅用于处置指导，不作为攻击事实证据，确认结论要求实体关联的事实来源、良性替代假设和反证。
- 人工审批机制：对涉及隔离主机等高风险处置动作保留人工审批门槛。
- 离线评测：基础回归集与公开情报场景集分别检查检索、工具选择、结论状态、引用、情报来源完整性和 grounding 违规，并支持 CI 阈值失败。
- 自部署入口：同时提供 CLI、MCP stdio 和带可选 API Key 的 FastAPI REST API，以及非 root Docker 镜像。
- 生产化扩展：当前资产与遥测仍为脱敏合成数据，CISA KEV 快照来自真实公开网络数据；生产落地时需替换为实际 CMDB、SIEM、EDR 和 SOAR 连接器。

## 架构流程

```text
Security Alert
  |
  v
LangGraph triage workflow
  |-- normalize_alert
  |-- plan_investigation
  |-- collect_context
  |     |-- policy-constrained tool selection
  |-- synthesize_findings
  |-- review_evidence (fail closed)
  |-- approval_gate
  |-- generate_report
  |
  v
Markdown / JSON report with evidence references

FastAPI                       MCP Server
  |-- GET /health               |-- asset_query
  |-- POST /v1/triage           |-- vulnerability_intel
                                |-- known_exploited_vulnerability
                                |-- log_search
                                |-- sop_search

Retrieval Layer
  |-- in-memory demo retriever
  |-- calibrated relevance threshold / abstention
  |-- pgvector adapter hook
  |-- Elasticsearch adapter hook

Observability
  |-- OpenTelemetry span hooks
  |-- Langfuse metadata hooks
```

## 当前能力

- 支持从样例告警中生成结构化研判结论，包括 `credential_stuffing`、`possible_web_shell`、`vulnerability_exposure`、`needs_more_evidence` 等类型。
- 支持规则规划器与 OpenAI-compatible 本地模型规划器，只允许调用五个预注册只读工具；未知工具会被 Schema 拒绝。
- 支持按资产、漏洞、CISA KEV、日志和 SOP 收集上下文，并记录工具执行 ID、成功状态、重试次数、结果数量和脱敏后的查询指纹。
- 通过 `EvidenceGate` 验证引用、事实来源、实体关联、事件类型和替代假设；门禁异常或伪造引用会进入 `review_required` / `pending_approval`，不会静默放行。
- 凭证攻击需达到失败量阈值并具备至少两类认证事件；WebShell 确认需跨日志来源与事件类型关联，单次登录失败和只有 KEV 的未知资产会保留为 `needs_more_evidence`。
- 自由文本动作不会直接进入审批逻辑；`action_type` 与 `action_risk` 必须符合场景 allowlist，报告动作由代码策略规范化。
- 研判结论附带 MITRE ATT&CK Technique ID，报告同时保留调查计划、推理后端和显式降级原因。
- 支持生成 Markdown 与 JSON 两种报告，报告默认写入 `reports/`。
- 支持对高危 WebShell 场景进入 `pending_approval` 状态；当前版本不包含真实处置执行器。
- 支持 CLI、MCP stdio、FastAPI 与 Docker；HTTP 写接口可通过 `X-API-Key` 保护。
- 保留 pgvector、Elasticsearch、OpenTelemetry 与 Langfuse 适配入口；默认测试不把未接通的可选服务算作已验证能力。

## 快速开始

要求 Python 3.11+。

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

运行默认告警样例：

```powershell
agentic-soc run-demo --auto-approve
```

运行 WebShell 样例，并观察人工审批门禁：

```powershell
agentic-soc run-demo --sample web_shell
```

同步当前 CISA KEV 公开情报，并运行基于官方公告的 MOVEit 场景：

```powershell
agentic-soc sync-intel --output threat-intel/cisa-kev.json `
  --cve CVE-2021-44228 --cve CVE-2022-22965 `
  --cve CVE-2023-34362 --cve CVE-2024-3400
$env:AGENTIC_SOC_THREAT_INTEL_PATH = "threat-intel/cisa-kev.json"
agentic-soc run-demo --sample cisa_moveit
```

启动 MCP Server：

```powershell
agentic-soc serve-mcp
```

终端 1 启动带 API Key 的 HTTP API：

```powershell
$env:AGENTIC_SOC_API_KEY = "replace-with-a-local-secret"
agentic-soc serve-api
```

终端 2 执行健康检查和研判请求：

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
$alert = @{
  alert_id = "api-demo-001"
  title = "Failed login burst against auth-gateway"
  description = "Repeated failed login and MFA failures for alice."
  severity_hint = "high"
  hostname = "auth-gateway"
  username = "alice"
} | ConvertTo-Json
Invoke-RestMethod http://127.0.0.1:8000/v1/triage `
  -Method Post -ContentType "application/json" `
  -Headers @{"X-API-Key"="replace-with-a-local-secret"} -Body $alert
```

运行离线评测：

```powershell
agentic-soc eval --fail-on-regression
agentic-soc eval --dataset src/agentic_soc/data/eval/real_world_cases.jsonl --fail-on-regression
```

构建并启动应用容器：

```powershell
$env:AGENTIC_SOC_API_KEY = "replace-with-a-local-secret"
docker compose up --build -d
```

以下 profile 目前只启动供适配器开发使用的基础设施，不会自动切换应用的本地检索或观测链路：

```powershell
docker compose --profile retrieval --profile observability up -d
```

Compose 使用命名卷 `soc-reports` 保存报告，以避免 Linux bind mount 的非 root 写权限问题。

使用 Ollama 或 vLLM 时，指向其 OpenAI-compatible endpoint。模型失败会在报告中显式记录并降级到规则引擎：

```powershell
$env:AGENTIC_SOC_REASONING_BACKEND = "openai-compatible"
$env:AGENTIC_SOC_LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:AGENTIC_SOC_LLM_MODEL = "your-local-model"
agentic-soc run-demo --auto-approve
```

## CLI 命令

```text
agentic-soc run-demo [--sample SAMPLE | --alert PATH] [--auto-approve]
agentic-soc serve-mcp
agentic-soc serve-api [--host HOST] [--port PORT]
agentic-soc eval [--dataset PATH] [--fail-on-regression]
agentic-soc sync-intel [--output PATH] [--cve CVE_ID] [--timeout-seconds N]
```

说明：

- `run-demo` 会读取一个告警 JSON，执行完整研判流程，并输出 Markdown 报告与结构化 JSON。
- `--auto-approve` 会关闭高风险动作的人工审批门禁，适合本地演示。
- `serve-mcp` 会暴露本项目的 SOC 工具，供 MCP Client 或 Agent 调用。
- `serve-api` 会启动 FastAPI；设置 `AGENTIC_SOC_API_KEY` 后，`POST /v1/triage` 要求 `X-API-Key`。
- `eval` 会输出检索、工具、结论、状态、引用和情报来源等指标；`--fail-on-regression` 在指标低于阈值或超过违规上限时返回非零退出码。
- `sync-intel` 只访问固定的 CISA HTTPS 域名，限制响应大小与超时，并将网络数据转换为可复现的离线快照。

## 目录结构

```text
src/agentic_soc/
  cli.py             CLI 入口
  api.py             FastAPI 自部署入口与 API Key 鉴权
  workflow.py        LangGraph 告警研判工作流
  reasoning.py       规则/本地模型推理与代码级证据门禁
  mcp_server.py      MCP 工具服务
  security_tools.py  资产、漏洞、日志、SOP 工具实现
  schemas.py         告警、证据、研判结论、报告等数据模型
  config.py          环境变量与运行配置
  observability.py   OpenTelemetry / Langfuse 接入点
  threat_intel.py    CISA KEV 安全同步、校验与快照生成
  rag/
    retriever.py     混合检索与 pgvector / Elasticsearch 适配点
  eval/
    offline.py       离线评测逻辑
  data/              随 wheel 分发的离线样例数据
    assets.json
    vulnerabilities.json
    threat_intel.json  真实 CISA KEV 精简快照及来源元数据
    logs.jsonl
    sample_alerts/
    knowledge/       SOP 知识库样例
    eval/            离线评测集

tests/
  test_api.py
  test_eval.py
  test_observability.py
  test_reasoning.py
  test_workflow.py
  test_tools.py
  test_retriever.py
  test_schemas.py
```

## 配置项

配置通过 `.env` 或环境变量读取，前缀为 `AGENTIC_SOC_`。

| 配置项 | 作用 |
| --- | --- |
| `AGENTIC_SOC_DATA_DIR` | 指定资产、日志、漏洞和知识库数据目录 |
| `AGENTIC_SOC_THREAT_INTEL_PATH` | 指定 `sync-intel` 生成的 CISA KEV 快照；未设置时使用随包快照 |
| `AGENTIC_SOC_THREAT_INTEL_MAX_AGE_DAYS` | 超过该天数时将情报证据标记为 stale |
| `AGENTIC_SOC_REPORT_DIR` | 指定报告输出目录 |
| `AGENTIC_SOC_REQUIRE_APPROVAL` | 是否对高风险处置动作启用审批 |
| `AGENTIC_SOC_MAX_TOOL_RETRIES` | 工具调用失败后的最大重试次数 |
| `AGENTIC_SOC_RETRIEVAL_MIN_SCORE` | SOP 检索最低绝对相关分，低于阈值时拒答 |
| `AGENTIC_SOC_REASONING_BACKEND` | `rules` 或 `openai-compatible` |
| `AGENTIC_SOC_LLM_BASE_URL` | Ollama/vLLM 等本地模型的 OpenAI-compatible `/v1` 地址 |
| `AGENTIC_SOC_LLM_MODEL` | 本地模型名称 |
| `AGENTIC_SOC_LLM_API_KEY` | 本地模型端点可选密钥；不要提交到仓库 |
| `AGENTIC_SOC_API_KEY` | REST 研判接口可选密钥；设置后启用 `X-API-Key` 校验 |
| `AGENTIC_SOC_OBSERVATION_BUFFER_SIZE` | 每类进程内观测事件的最大保留数量，避免长期服务无界增长 |
| `AGENTIC_SOC_OTEL_EXPORTER_OTLP_ENDPOINT` | OpenTelemetry OTLP 上报地址 |
| `AGENTIC_SOC_LANGFUSE_PUBLIC_KEY` | Langfuse public key |
| `AGENTIC_SOC_LANGFUSE_SECRET_KEY` | Langfuse secret key |
| `AGENTIC_SOC_PGVECTOR_DSN` | pgvector 数据库连接串 |
| `AGENTIC_SOC_ELASTICSEARCH_URL` | Elasticsearch 地址 |

参考配置见 `.env.example`。

Compose 会显式透传 API、审批、重试、检索阈值、本地模型和观测缓冲配置；容器访问宿主机模型时使用 `AGENTIC_SOC_DOCKER_LLM_BASE_URL`。pgvector、Elasticsearch、OpenTelemetry 和 Langfuse 仍是可选适配入口，基础镜像不会因启动 profile 而自动启用它们。

## 真实网络数据验证（2026-07-29）

- 从 CISA KEV 官方 JSON 获取目录版本 `2026.07.27`，完整源文件 SHA-256 为 `e0326281b91c4f9a5be6bc01b0d0edbbfa933643bc96e5382cd1081b16d8170a`，精简保留本项目涉及的四个 CVE。
- 使用 CISA `AA23-158A` 中公开的 `human2.aspx`、`X-siLock-Comment` 防御性指标构造 MOVEit 脱敏遥测，并通过 NVD 核对 CVSS、产品条件和漏洞描述。
- 四案例公开情报场景集覆盖 MOVEit WebShell 关联、PAN-OS 已知利用漏洞暴露、KEV 命中但无本地资产证据、单次登录失败拒绝过度确认；参考运行中所有阈值指标通过且 grounding violation 为 `0`。
- 以上结果只证明当前四个固定场景的可复现行为，不代表生产告警准确率。数据来源、逐案例结果和剩余短板见 [真实数据验证报告](docs/real-world-validation.md)。

## 开源调研与取舍（2026-07-15）

本次改良核验了仓库代码、许可证、测试目录和近期 CI，而不是只按 Star 数选项目。当前实现未直接复制第三方代码，主要借鉴经过验证的工程约束：

| 项目 | 许可证 / 核验情况 | 本项目采用的设计 |
| --- | --- | --- |
| [benny-watchman](https://github.com/jwndlng/benny-watchman) | Apache-2.0；REST、MCP、Docker 与多条 CI 可运行 | REST + MCP 双入口、容器健康检查 |
| [OpenTriage Agentic SOC](https://github.com/far-light/OpenTriage-Agentic-SOC) | Apache-2.0；Solver-Critic 结构可运行，但部分连接器仍标为实验性 | 规划与 Critic 分离；Critic 异常改为 fail-closed，不沿用其 fail-open 行为 |
| [SAVVYDFIR-MCP](https://github.com/kismatkunwar89/SAVVYDFIR-MCP) | MIT；证据溯源和替代假设门禁有参数化测试 | Tool Execution ID、独立来源、替代假设和伪造引用降级 |
| [Wazuh OpenClaw Autopilot](https://github.com/gensecaihq/Wazuh-Openclaw-Autopilot) | MIT；可离线部署，但核验时最新总 CI 因 lint/依赖审计失败 | 只采用本地模型与动作策略思路，不引入其依赖栈 |
| [SentinelLoop](https://github.com/Maestro-jr/SentinelLoop) | MIT；可运行演示，但测试和 CI 覆盖较弱 | 本地模型失败后使用确定性 planner，并保留显式降级记录 |

未采用“多 Agent 数量越多越好”的结构。当前只保留 Planner -> Investigator -> Evidence Critic 三段职责，使安全边界和离线测试可解释。

## 生产化接入建议

当前仓库默认使用本地样例数据，便于公开展示和测试。要接入真实安全运营环境，可以按以下方向改造：

- 将 `SecurityToolbox` 中的本地查询替换为真实 MCP Client，连接 CMDB、SIEM、EDR、WAF、漏洞情报和工单系统。
- 将 `log_search` 对接 Splunk、Elasticsearch、OpenSearch 或厂商 SOC 日志接口。
- 当前 `approval_gate` 只生成待审批状态；生产环境需增加 LangGraph interrupt/checkpointer、审批身份凭证、幂等键和拒绝/恢复流程。
- 将处置动作接入 Tines、Shuffle、SOAR Playbook 或自研自动化平台。
- pgvector/Elasticsearch 当前仍是适配器入口；生产环境还需补迁移、入库、真实 embedding、健康检查与集成测试。
- 增加调查持久化、告警指纹去重和 hash-chained 审计账本，再允许任何真实处置动作。
- 接入统一认证、租户隔离、字段脱敏、审计日志和操作留痕，避免敏感告警数据直接进入模型上下文。

## 开发与验证

```powershell
ruff check .
pytest
agentic-soc run-demo --auto-approve
agentic-soc eval --fail-on-regression
agentic-soc eval --dataset src/agentic_soc/data/eval/real_world_cases.jsonl --fail-on-regression
docker build -t agentic-soc-assistant:local .
```

CI 在 Python 3.11/3.12 上执行 Ruff、测试、基础回归集和公开情报场景集阈值，并通过 Docker Compose 启动非 root 应用容器完成健康检查。

## 安全说明

- 仓库中的 CISA KEV 字段来自公开网络数据；资产、告警和日志为脱敏合成数据，不包含真实客户信息，也未对任何真实目标发起探测。
- 不要把真实告警 Payload、内网 IP、账号、Token、Cookie、工单截图或客户名称提交到公开仓库。
- 工具观测默认只保留查询 SHA-256，不在报告或 trace 中写入完整查询。
- CLI 与 Compose 的宿主机端口默认绑定 `127.0.0.1`；镜像内部监听 `0.0.0.0`。直接运行镜像或对外发布时必须设置 API Key，并在网关补 TLS、身份认证、限流和租户授权。
- 本地模型接收的告警、日志和文档均按不可信数据处理，未知工具与伪造 Evidence ID 会被代码级 Schema/门禁拒绝。

## License

MIT
