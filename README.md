# PolicyEngine —— 病历访问策略引擎

一个用纯 Ruby（仅标准库）实现的访问策略引擎。信息科用受限 DSL 把访问规则写成代码块，
引擎逐条评估后裁决医生能否访问某份病历。核心目标是**安全收口**：无论规则里出现
控制流逃逸、运行期报错还是返回怪值，引擎对外只给出「放行」或「带审计记录的拒绝」。

## 为什么需要它

演练中发现，若让规则写任意 Ruby，规则块里的一句提前 `return`、一个中断循环的
`break`、或一处 `raise` 再被 `rescue` 吞掉，就可能直接跳出引擎的判定方法、
带出一个放行结果，或让本该拒绝的异常被收尾代码悄悄吞掉。本引擎用**纵深防御**
彻底关掉这些口子。

## 安全模型：三道闸门

| 闸门 | 位置 | 职责 |
|------|------|------|
| 1. 静态校验 `StaticValidator` | 编译期，规则加载前 | 用 Ripper 解析 AST，拒绝一切逃逸/反射/命令执行构造，非法规则**根本不会被加载** |
| 2. 运行期沙箱 `RuleSandbox` | 每条规则执行时 | 基于 `BasicObject` 的空白对象 + 方法白名单，规则摸不到 `eval/send/class/Kernel` |
| 3. 引擎边界 `Engine` | 判定收口 | 统一 `rescue Exception`，把任何漏网异常、超时、怪值、控制流逃逸收敛为「拒绝 + 审计」 |

### 编译期被拒绝的构造（第一道闸门）

- **控制流逃逸**：`return / break / next / redo / retry / yield / super / for / BEGIN / END`
- **异常吞没面**：`begin/rescue/ensure`、`raise / fail / throw / catch`
- **反射与元编程**：`eval / instance_eval / instance_exec / send / __send__ / method / binding / class / define_method / const_get …`
- **作用域突破**：顶层常量 `::Object`、任意常量引用 `Kernel`、全局变量 `$x`、类变量 `@@x`、实例变量 `@x`、`alias / undef / defined?`
- **命令执行与动态加载**：反引号 `` `ls` ``、`system / exec / spawn / fork / load / require / autoload`
- **lambda/proc 字面量**、裸 `loop / exit / abort / sleep / trap / at_exit`
- 任何 Ruby **语法错误**

### 运行期兜底（第二、三道闸门）

- 沙箱 `method_missing` 对未授权方法一律抛 `SandboxViolation`，不回退到 `Kernel/Object`
- `__send__/send` 被重写为永远拒绝；`instance_eval` 被移除
- 规则返回值必须是 `allow/deny/abstain` 三枚冻结哨兵对象之一；`nil/true/字符串/数字` 等怪值 → 拒绝并记 `invalid_return`
- 规则内任何异常（含 `LocalJumpError`、`SystemExit`、`NoMethodError`、栈溢出）→ 拒绝并记 `rule_error`，**不冒泡、不杀进程**
- 死循环由 `Timeout` 兜底 → 拒绝并记 `rule_timeout`
- 仅 `SignalException` 与 Ruby 解释器致命错误允许冒泡（进程级信号不该被业务逻辑吞）
- 收口方法**绝不使用 `ensure` 里 `return`** 这类会吞异常的反模式

## 裁决语义

- **默认拒绝（deny by default）**：没有任何规则显式 `allow` → 拒绝
- **拒绝优先（deny-overrides）**：任一规则显式 `deny` → 立即拒绝，否决此前所有 `allow`
- **弃权（abstain）**：本规则不表态，继续评估下一条
- 规则按 `priority` 降序、加载顺序升序评估

## 规则怎么写（DSL）

```ruby
# rules/baseline.rb
group "病历查看", resources: ["medical_record"] do
  rule "主治医生可读在管病历" do
    select actions: ["view"], roles: ["attending"]
    priority 200
    decide do
      if env("attending_id") == subject
        allow
      else
        deny "非该病历主治医生"
      end
    end
  end

  rule "科主任可看本科室病历" do
    select actions: ["view"], roles: ["dept_head"]
    priority 150
    decide do
      if env("owner_department") == env("doctor_department")
        allow
      else
        abstain
      end
    end
  end
end

group "病历导出", resources: ["medical_record"] do
  rule "仅科主任可导出" do
    select actions: ["export"]
    priority 300
    decide do
      role?("dept_head") ? allow : deny("导出需要科主任角色")
    end
  end
end
```

### 顶层 DSL 方法

| 方法 | 作用 |
|------|------|
| `rule(id) { ... }` | 定义一条规则 |
| `group(label, 选择器) { ... }` | 规则分组，选择器与内部规则取**交集**（嵌套只收窄、不放宽） |
| `select(actions:, resources:, roles:)` | 声明适用范围，任一维度省略表示不限 |
| `priority(n)` | 优先级，默认 100，数值越大越先评估 |
| `decide { ... }` | 判定体，只能用沙箱白名单接口 |
| `import "相对路径.rb"` | 导入同根目录下规则文件，禁止目录穿越 |

### decide 块内可用接口（白名单）

`action` `resource_type` `resource_id` `subject` `roles` `role?(name)` `env(key)`
`allow` `deny(reason)` `abstain`（别名 `next_rule`） `numeric?(v)` `now` `log(msg)`

> 不要写「无条件兜底 `deny`」——在 deny-overrides 语义下它会否决所有 `allow`。
> 兜底交给引擎的默认拒绝完成；需要带原因的拒绝时写成**带条件**的 `deny`。

## 快速上手

```ruby
require "policy_engine"

# 一次性构建（编译目录 + 挂 JSONL 审计 + 装配引擎）
engine = PolicyEngine.build(
  rules_dir: "./rules",
  audit_file: "./audit.jsonl"
)

request = PolicyEngine::AccessRequest.new(
  action: "view",
  resource_type: "medical_record",
  resource_id: "MR-2026-001",
  subject: "D001",
  roles: ["attending"],
  env: { "attending_id" => "D001", "owner_department" => "cardio" }
)

result = engine.evaluate(request)
result.allowed?   # => true/false
result.reason     # => 人类可读原因
result.rule_id    # => 拍板规则
result.to_h       # => 结构化结果
```

## 热加载

```ruby
engine, reloader = PolicyEngine.build(
  rules_dir: "./rules",
  audit_file: "./audit.jsonl",
  auto_reload: true,        # 启动后台轮询线程
  poll_interval: 1.0
)

# 也可手动触发：reloader.load!
# 也可在已知变更后立即唤醒：reloader.poke
```

- **先编译、后替换**：新规则集任何一条编译失败，旧版本继续在线服务，并记 `reload_failed`
- 指纹纳入「mtime + 大小 + 内容哈希」，规避同秒多次修改的漏检
- 规则集对象完全冻结，通过原子引用替换上线，读路径无锁、线程安全
- 版本号单调递增，失败加载不占用版本号

## 审计

每条拒绝、规则异常、超时、怪值、热加载事件都生成结构化记录（JSONL 一行一个 JSON）：

```json
{"ts":"2026-12-01T08:30:00.123Z","kind":"rule_error","decision":"DENY",
 "rule_id":"逃逸规则","rule_path":"rules/x.rb","action":"view",
 "resource_type":"medical_record","subject":"D001",
 "error_class":"LocalJumpError","message":"规则执行异常，按拒绝处理"}
```

- 审计 sink 可替换：`JsonAuditSink`（落盘）、`MemorySink`（测试）、自定义对象（响应 `call(event)`）
- **审计写入失败绝不影响裁决**，异常只告警到 stderr

## 性能

选择器在编译期建哈希索引，运行期用固定次数哈希读取取候选，工作量与规则总量解耦。

```
$ ruby benchmarks/benchmark.rb 3000
规则总数: 3001
命中候选: 1 条
平均耗时: 0.013 ms/次
p50: 0.011 ms   p95: 0.014 ms   p99: 0.019 ms
```

几千条规则下单次判定在**几十微秒**量级，远低于毫秒目标。

## 测试

```
$ rake test            # 或 ruby -Itest -Ilib test/test_*.rb
41 runs, 42 assertions, 0 failures, 0 errors, 0 skips
```

覆盖：静态校验（30+ 攻击构造）、裁决语义、运行期沙箱兜底、热加载与失败保留、
目录穿越防护、嵌套选择器交集、审计落盘、3000 规则性能。

## 工程边界与运维建议

- 本引擎是**进程内受限 DSL**，不是绝对的强隔离沙箱。Ruby 历史上的 `$SAFE`/
  `taint` 已废弃，纯库级沙箱不应被当作不可信代码的唯一防线。本引擎的定位是：
  规则由信息科受控编写，静态校验 + 白名单沙箱挡住意外与常见逃逸；
  若未来要让**完全不可信方**提交规则，应再加一层 OS 进程隔离（独立 worker、
  seccomp/容器、只读文件系统），引擎内核可原样放进 worker。
- 判定超时默认 1 秒，可按 SLA 调整；`Timeout` 基于线程中断，对纯 CPU 死循环有效，
  对阻塞在外部 C 扩展的调用可能延迟生效。
- 规则应保持为纯判定逻辑，不要在规则里做 IO；所有副作用通过审计通道表达。

## 目录结构

```
lib/policy_engine.rb                 入口与工厂
lib/policy_engine/
  static_validator.rb                第一道闸门：Ripper AST 静态校验
  rule_sandbox.rb                    第二道闸门：BasicObject 白名单沙箱
  engine.rb                          第三道闸门：边界收口、默认拒绝、超时
  decision.rb                        冻结决策哨兵 allow/deny/abstain
  evaluation_context.rb              规则运行期只读上下文
  compiler.rb                        DSL 编译、嵌套 group、import 防护
  rule_set.rb                        选择器哈希索引
  rule.rb / access_request.rb        规则与请求值对象
  reloader.rb                        热加载（条件变量协调、原子替换）
  audit.rb                           结构化审计与多 sink
  errors.rb / version.rb
test/                                minitest 套件
examples/                            规则示例与端到端 demo
benchmarks/                          性能基准
```
