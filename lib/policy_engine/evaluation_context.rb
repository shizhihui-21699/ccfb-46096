# frozen_string_literal: true

module PolicyEngine
  # 规则块运行期能看到的「世界」。
  #
  # 安全要点：
  # * 整个对象 freeze，规则无法就地改写请求或挂实例变量；
  # * 只暴露白名单内的只读方法，配合 RuleSandbox 的 method_missing 兜底，
  #   规则拿不到 eval/send/class/instance_variable_set 等逃逸面；
  # * 不继承任何业务对象，避免把宿主方法带进规则作用域。
  class EvaluationContext
    attr_reader :request, :rule

    def initialize(request, rule)
      @request = request
      @rule = rule
      freeze
    end

    # ---- 请求字段的便捷读取（全部只读） ----
    def action
      @request.action
    end

    def resource_type
      @request.resource_type
    end

    def resource_id
      @request.resource_id
    end

    def subject
      @request.subject
    end

    def roles
      @request.roles
    end

    def role?(name)
      @request.role?(name)
    end

    def env(key = nil)
      key.nil? ? @request.env : @request.env[key]
    end

    # ---- 决策构造（返回冻结哨兵对象，不提前返回） ----
    def allow
      Decision::ALLOW
    end

    def deny
      Decision::DENY
    end

    # 弃权：本规则不表态，交由后续规则与默认裁决。
    def abstain
      Decision::ABSTAIN
    end
    alias next_rule abstain

    # ---- 仅保留的少量纯函数工具，避免规则被迫去找 Kernel ----
    def numeric?(value)
      return true if value.is_a?(Numeric)
      return false unless value.is_a?(String)
      !value.match?(/\A-?\d+(\.\d+)?\z/.freeze).nil?
    end

    def now
      # 用 block 形式调用，不暴露 Time 常量本身。
      Time.now
    end

    def log(message)
      # 规则内的说明性日志走审计通道，标记为 note，绝不影响裁决。
      Audit.record_note(@rule, @request, message)
      nil
    end
  end
end
