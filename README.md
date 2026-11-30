sec7-waf-rules
==============

WAF 规则引擎的回归报告，构建 2026.11。这一轮发现的问题：优先级 0 的规则被接受，未知动作 log 也能入库；前缀条件在 URI 中间就命中了，equals 还被做成了大小写不敏感；请求头没折叠大小写，重复头取的是第一个值；count 规则被当成 block，直接终止；同优先级的规则按 id 排，而不是声明顺序；没规则命中时默认拦截；评分只统计 block 规则。

规则这样定：id 非空、不超过 64 位，priority 取 1 到 1000，field 只能是 uri、method、body 或者 header:<名称>，operator 只能是 equals、prefix、contains、regex，pattern 非空且不超过 256 位，action 只能是 allow、block、count，score 是非负整数。请求头名称去空白、转小写，重复头取最后一次，值去首尾空白。equals 区分大小写，prefix 只匹配开头，contains 匹配任意位置，regex 写错就当不匹配。

评估按 priority 升序，同优先级保持声明顺序：count 记一笔账接着走，block 立即拒绝，allow 立即放行，全耗完了按 pass 处理。评分把所有命中规则的 score 累加，跟动作无关。规则命中不能改动请求本身，结论和评分都基于原始请求。

流水线从 idle 到 normalized、matched、scored、logged 单向推进，重复或者跳级拒绝，中止回到上一检查点。

同优先级规则顺序稳定；同一请求重复评估，结论和评分一致；请求头书写顺序不影响结果。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |