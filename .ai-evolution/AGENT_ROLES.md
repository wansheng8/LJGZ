# AGENT_ROLES

Chief Orchestrator（总控）→ 架构分析 / 开发修复 / 测试质量 / 安全审计 / 性能优化 / 缺陷预测 / 质量裁决
— 以角色顺序模拟执行（无真实多 Agent 并行）；每轮记录在 ITERATION_LOG。
质量裁决独立于开发，可 REJECT；未经 CI 验证不得标 PASS。
