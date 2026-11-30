# frozen_string_literal: true

require "timeout"

require_relative "decision"
require_relative "evaluation_context"
require_relative "rule_sandbox"
require_relative "audit"

module PolicyEngine
  # 一次判定的结构化结果（不可变）。
  class DecisionResult
    attr_reader :allowed, :reason, :rule_id, :version, :evaluated, :duration_ms

    def initialize(allowed:, reason:, rule_id:, version:, evaluated:, duration_ms:)
      @allowed = allowed
      @reason = reason
      @rule_id = rule_id
      @version = version
      @evaluated = evaluated
      @duration_ms = duration_ms
      freeze
    end

    def denied?
      !@allowed
    end

    def allowed?
      @allowed
    end

    def to_h
      {
        allowed: @allowed,
        reason: @reason,
        rule_id: @rule_id,
        rule_set_version: @version,
        evaluated_rules: @evaluated,
        duration_ms: @duration_ms
      }
    end
  end

  # 判定引擎。线程安全：规则集通过原子替换热加载，读路径不加锁。
  #
  # 安全契约（无论规则如何失控，对外只暴露两种结果：放行或带记录的拒绝）：
  #   * 默认拒绝：没有任何规则显式 allow => DENY；
  #   * 拒绝优先：任何一条规则显式 deny => 立即 DENY（deny-overrides）；
  #   * 怪值拒绝：规则返回非 Decision 对象 => DENY + 审计；
  #   * 异常拒绝：规则抛错、超时、控制流逃逸被接住 => DENY + 审计；
  #   * 收口方法绝不使用「ensure 里 return」这类会吞异常的反模式。
  class Engine
    # 规则评估超时（秒）。默认 1 秒，可在构造时调整或关闭。
    DEFAULT_TIMEOUT = 1.0

    attr_reader :rule_set

    def initialize(rule_set: nil, timeout: DEFAULT_TIMEOUT, audit_sink: nil)
      @rule_set = rule_set
      @timeout = timeout
      @swap_mutex = Mutex.new
      Audit.sink = audit_sink if audit_sink
    end

    # 热加载入口：原子替换当前规则集。新集合必须先完整编译成功，
    # 失败时保留旧集合继续服务，绝不让半成品上线。
    def replace_rule_set(new_set)
      @swap_mutex.synchronize { @rule_set = new_set }
      new_set
    end

    # 主判定入口。这是唯一对外的收口方法，保证不向外抛业务异常。
    def evaluate(request)
      started = monotime
      rule_set = current_rule_set

      # 没有任何规则集：默认拒绝并记录。
      if rule_set.nil?
        return deny_result("无可用规则集，默认拒绝", nil, 0, started)
      end

      candidates = rule_set.candidates(request)
      evaluated = 0
      allow_rule = nil # 局部变量保存「最近一条 allow」，线程间天然隔离

      # 整轮评估套一个超时护栏，防止规则写死循环拖垮判定线程。
      begin
        Timeout.timeout(@timeout) do
          candidates.each do |rule|
            next unless rule.role_match?(request)

            evaluated += 1
            decision = invoke_rule(rule, request)

            # 拒绝优先：第一条显式 deny 立即收口。
            if decision.deny?
              return finish(false, "规则显式拒绝: #{rule.id}", rule.id,
                            rule_set.version, evaluated, started)
            end
            # allow 先记下但不立即返回——后续规则仍可升级为 deny。
            if decision.allow?
              allow_rule = rule.id
            end
            # abstain：继续下一条。
          end
        end
      rescue Timeout::Error => e
        Audit.emit(kind: "rule_timeout", decision: "DENY", request: request,
                   error: e, message: "规则评估超过 #{@timeout}s")
        return deny_result("规则评估超时，默认拒绝", nil, evaluated, started)
      rescue Exception => e # rubocop:disable Lint/RescueException
        # 最外层兜底：任何未预期的逃逸（含 LocalJumpError、SystemExit、
        # ThreadError、SandboxViolation 等）都收敛为拒绝，绝不放行。
        # SignalException/fatal 单独判断：进程级信号不应被策略引擎吞掉。
        raise if uncatchable?(e)

        Audit.emit(kind: "engine_error", decision: "DENY", request: request,
                   error: e, message: "判定过程发生未预期异常")
        return deny_result("引擎异常，默认拒绝: #{e.class}", nil, evaluated, started)
      end

      if allow_rule
        finish(true, "规则显式放行", allow_rule, rule_set.version,
               evaluated, started)
      else
        Audit.emit(kind: "default_deny", decision: "DENY", request: request,
                   message: "无规则显式放行，默认拒绝")
        finish(false, "无规则显式放行，默认拒绝", nil, rule_set.version,
               evaluated, started)
      end
    end

    def allowed?(request)
      evaluate(request).allowed
    end

    private

    # 执行单条规则，并把任何失控情况规范化。
    def invoke_rule(rule, request)
      context = EvaluationContext.new(request, rule)
      sandbox = RuleSandbox.new(context)
      raw = sandbox.__run__(rule.block)

      decision = Decision.coerce(raw)
      if decision.nil?
        # 怪值：规则返回了 nil/true/字符串/自定义对象等非 Decision。
        Audit.emit(kind: "invalid_return", decision: "DENY", rule: rule,
                   request: request,
                   message: "规则返回非法决策值: #{raw_safe_inspect(raw)}")
        Decision::DENY
      else
        decision
      end
    rescue Exception => e # rubocop:disable Lint/RescueException
      raise if uncatchable?(e)

      # 规则内部的任何异常（含控制流逃逸 LocalJumpError、SandboxViolation、
      # NoMethodError、TypeError……）都按「该规则拒绝」处理并留痕。
      Audit.emit(kind: "rule_error", decision: "DENY", rule: rule,
                 request: request, error: e,
                 message: "规则执行异常，按拒绝处理")
      Decision::DENY
    end

    def uncatchable?(error)
      # 只有进程级信号与 Ruby 解释器致命错误才允许冒泡；
      # SystemStackError（深嵌套/无限递归）也要收敛成拒绝。
      error.is_a?(SignalException) || fatal_error?(error)
    end

    def fatal_error?(error)
      # 不同 Ruby 版本致命错误类名不一（fatal / RubyVM::...Error），
      # 用类名字符串判断，避免硬依赖具体常量。
      name = error.class.name.to_s
      name == "fatal" || name.end_with?("fatal")
    end

    def current_rule_set
      @swap_mutex.synchronize { @rule_set }
    end

    def monotime
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def finish(allowed, reason, rule_id, version, evaluated, started)
      DecisionResult.new(
        allowed: allowed,
        reason: reason,
        rule_id: rule_id,
        version: version,
        evaluated: evaluated,
        duration_ms: ((monotime - started) * 1000.0).round(3)
      )
    end

    def deny_result(reason, rule_id, evaluated, started)
      Audit.emit(kind: "default_deny", decision: "DENY",
                 request: nil, message: reason)
      finish(false, reason, rule_id, current_rule_set&.version, evaluated, started)
    end

    # 审计里安全地描述怪值，不直接调用可能被规则重写过的 inspect。
    def raw_safe_inspect(raw)
      c = raw.class
      "#<#{c.name || c.inspect}>"
    rescue StandardError
      "<uninspectable>"
    end
  end
end
