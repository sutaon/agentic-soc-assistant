# Agentic SOC 安全运维辅助研判系统

这是一个面向企业安全运营中心的开源样板项目，定位为：

- 安全运维 Agent
- MCP 工具接入
- RAG 知识库
- Agent 评测与可观测

项目基于 LangGraph 编排告警研判工作流，通过 MCP Server 暴露资产查询、漏洞情报、日志检索和 SOP 知识库工具；默认用本地样例数据跑通端到端流程，同时提供 pgvector 与 Elasticsearch 适配层，用于落地混合检索。系统支持证据引用、人工审批、失败重试、处置报告生成，并预留 Langfuse 与 OpenTelemetry trace 接入。离线评测模块覆盖检索召回、工具调用成功率和答案忠实度，可继续接入 RAGAS/DeepEval。

## 架构

```text
Alert
  |
  v
LangGraph triage workflow
  |-- normalize alert
  |-- query assets / vuln intel / logs through tool gateway
  |-- retrieve SOP evidence through hybrid RAG
  |-- decide severity, actions, confidence
  |-- human approval gate for risky actions
  |-- generate cited incident report
  |
  v
Report + trace + eval artifacts

MCP Server
  |-- asset_query
  |-- vulnerability_intel
  |-- log_search
  |-- sop_search

Hybrid RAG
  |-- pgvector semantic search adapter
  |-- Elasticsearch BM25 adapter
  |-- in-memory demo retriever
```

## 快速开始

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
agentic-soc run-demo --auto-approve
```

启动 MCP Server：

```bash
agentic-soc serve-mcp
```

运行离线评测：

```bash
agentic-soc eval
```

启动本地 pgvector、Elasticsearch 和 Jaeger：

```bash
docker compose up -d
```

## 目录

```text
src/agentic_soc/
  workflow.py       LangGraph 告警研判流程
  mcp_server.py     MCP 工具服务
  security_tools.py 资产、漏洞、日志和 SOP 工具实现
  rag/              混合检索与 pgvector/ES 适配层
  eval/             离线评测数据集与指标
  observability.py  OpenTelemetry/Langfuse trace 接入
data/
  knowledge/        SOP 知识库样例
  sample_alerts/    告警样例
  eval/             离线评测集
tests/              单元测试
```

## 关键能力

- LangGraph 工作流：把告警标准化、工具调用、证据检索、研判、审批和报告生成拆成清晰节点。
- MCP Server：使用统一工具协议暴露 SOC 常用能力，后续可替换为真实 CMDB、SIEM、漏洞情报和工单系统。
- 混合检索：样例环境内置 BM25-like + hash embedding 检索；生产环境可接 pgvector 和 Elasticsearch。
- 证据引用：每条结论都绑定 Evidence ID，报告使用 `[E1]` 形式引用来源。
- 人工审批：高风险动作默认进入 `pending`，只有显式自动审批或外部审批通过后才会执行处置动作。
- 失败重试：工具调用由统一 retry 包装，失败信息进入 trace 和最终状态。
- 可观测：OpenTelemetry span 覆盖关键节点，Langfuse 可记录 Agent 输入、输出和元数据。
- 离线评测：内置 JSONL 评测集，输出检索召回、工具成功率和忠实度代理指标。

## 生产化改造建议

- 将 `SecurityToolbox` 替换为真实 MCP client，连接企业 CMDB、SIEM、EDR、漏洞情报和 SOAR。
- 用 pgvector 存储 SOP/知识库语义向量，用 Elasticsearch 承载关键词与过滤检索。
- 把 `ApprovalPolicy` 接入工单或 IM 审批流，保留审批人、时间和处置理由。
- 将 `OfflineEvaluator` 的代理指标替换或补充为 RAGAS/DeepEval 的正式指标。
- 接入统一身份认证、租户隔离、审计日志和敏感字段脱敏。
