# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "minitest/autorun"
require "policy_engine"

module TestHelpers
  def setup
    # 每个用例前重置全局审计 sink，避免跨用例状态污染。
    PolicyEngine::Audit.sink = PolicyEngine::Audit::NullSink.new
    super
  end

  def memory_sink
    PolicyEngine::Audit::MemorySink.new
  end

  def build_engine(source, sink = memory_sink, timeout: 1.0)
    PolicyEngine.from_source(source, audit_sink: sink, timeout: timeout)
  end

  def request(action: "view", resource_type: "medical_record", **opts)
    PolicyEngine::AccessRequest.new(action: action,
                                    resource_type: resource_type, **opts)
  end

  # 断言一段规则源码在编译期被拒。
  def assert_compile_rejected(source)
    assert_raises(PolicyEngine::RuleCompileError) do
      PolicyEngine::Compiler.new.compile_source(source)
    end
  end
end
