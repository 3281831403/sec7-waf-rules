sec7-waf-rules
==============

测试报告（WAF 规则引擎回归，构建 2026.11）——本轮发现：优先级 0 的规则被接受，未知动作 log 也能入库；前缀条件在 URI 中间命中，equals 被做成大小写不敏感；请求头未折叠大小写且重复头取首值；count 规则被当成 block 直接终止；同优先级规则按 id 而不是声明顺序执行；无规则命中时默认拦截；评分只统计 block 规则。契约：规则 id 非空且不超 64，priority 取 1 到 1000，field 仅 uri、method、body 或 header:<名称>，operator 仅 equals、prefix、contains、regex，pattern 非空且不超 256，action 仅 allow、block、count，score 为非负整数；请求头名称去空白并转小写，重复头取最后一次，值去首尾空白；equals 区分大小写，prefix 只匹配开头，contains 匹配任意位置，regex 非法即不匹配；评估按 priority 升序、同优先级保持声明顺序，count 记账后继续，block 立即拒绝，allow 立即放行，全部耗尽按 pass；评分累加所有命中规则的 score，与动作无关，且规则命中不得修改请求本身，结论与评分都基于原始请求。流水线 idle→normalized→matched→scored→logged 单向推进，重复或跳级拒绝；中止恢复上一检查点。不变量：同优先级规则顺序稳定；同一请求重复评估结论与评分一致；请求头书写顺序不影响结果。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |