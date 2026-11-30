# frozen_string_literal: true

# PolicyEngine —— 病历访问策略引擎
#
# 仅依赖 Ruby 标准库。推荐通过 PolicyEngine.build 构建：
#
#   engine = PolicyEngine.build(rules_dir: "./rules", audit_file: "./audit.jsonl")
#   result = engine.evaluate(PolicyEngine::AccessRequest.new(
#     action: "view", resource_type: "medical_record", subject: "D001", ...
#   ))
#   result.allowed? # => true/false
#
require_relative "policy_engine/version"
require_relative "policy_engine/errors"
require_relative "policy_engine/decision"
require_relative "policy_engine/access_request"
require_relative "policy_engine/evaluation_context"
require_relative "policy_engine/audit"
require_relative "policy_engine/static_validator"
require_relative "policy_engine/rule"
require_relative "policy_engine/rule_set"
require_relative "policy_engine/rule_sandbox"
require_relative "policy_engine/compiler"
require_relative "policy_engine/engine"
require_relative "policy_engine/reloader"

module PolicyEngine
  class << self
    #   rules_dir   规则目录（必填）
    #   audit_file  JSONL 审计文件路径；与 audit_sink 二选一
    #   audit_sink  自定义审计 sink（如 Audit::MemorySink）；nil 且无 audit_file
    #               时用空 sink（不推荐生产）
    #   timeout     单轮判定超时秒数，默认 1.0
    #   auto_reload true 时返回 [engine, reloader]，并启动热加载轮询
    def build(rules_dir:, audit_file: nil, audit_sink: nil,
              timeout: Engine::DEFAULT_TIMEOUT,
              auto_reload: false, poll_interval: 1.0)
      sink = audit_sink ||
             (audit_file ? Audit::JsonAuditSink.new(audit_file) : Audit::NullSink.new)
      engine = Engine.new(timeout: timeout, audit_sink: sink)
      reloader = Reloader.new(root: rules_dir, engine: engine,
                              poll_interval: poll_interval, audit_sink: sink)
      reloader.load!

      if auto_reload
        reloader.start
        [engine, reloader]
      else
        engine
      end
    end

    # 从内联源码构建（测试/嵌入式场景）。
    def from_source(source, audit_sink: nil, timeout: Engine::DEFAULT_TIMEOUT)
      sink = audit_sink || Audit::NullSink.new
      rule_set = Compiler.new.compile_source(source)
      Engine.new(rule_set: rule_set, timeout: timeout, audit_sink: sink)
    end
  end
end
