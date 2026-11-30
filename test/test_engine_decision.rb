# frozen_string_literal: true

require_relative "test_helper"

# 裁决语义与安全契约：默认拒绝、deny-overrides、怪值拒绝、异常收敛、审计留痕。
class EngineDecisionTest < Minitest::Test
  include TestHelpers

  def test_default_deny_when_no_rule_matches
    engine = build_engine("rule('x'){ select actions:['print']; decide { allow } }")
    result = engine.evaluate(request(action: "view"))
    assert result.denied?
    assert_equal "无规则显式放行，默认拒绝", result.reason
  end

  def test_default_deny_without_any_rule_set
    engine = PolicyEngine::Engine.new(audit_sink: memory_sink)
    result = engine.evaluate(request)
    assert result.denied?
    assert_match(/无可用规则集/, result.reason)
  end

  def test_explicit_allow
    engine = build_engine("rule('x'){ select actions:['view']; decide { allow } }")
    result = engine.evaluate(request)
    assert result.allowed?
    assert_equal "x", result.rule_id
  end

  def test_deny_overrides_allow
    src = <<~RULES
      rule "放行" do
        select actions: ["view"]
        priority 200
        decide { allow }
      end
      rule "否决" do
        select actions: ["view"]
        priority 100
        decide { deny "硬否决" }
      end
    RULES
    engine = build_engine(src)
    result = engine.evaluate(request)
    assert result.denied?
    assert_equal "否决", result.rule_id
  end

  def test_higher_priority_runs_first
    src = <<~RULES
      rule "低优先级拒绝" do
        select actions: ["view"]
        priority 50
        decide { deny "不该先到这里" }
      end
      rule "高优先级放行" do
        select actions: ["view"]
        priority 300
        decide { allow }
      end
    RULES
    engine = build_engine(src)
    # 高优先级 allow 先记录，但低优先级 deny 仍会否决（deny-overrides）。
    assert engine.evaluate(request).denied?
  end

  def test_abstain_falls_through_to_allow
    src = <<~RULES
      rule "弃权" do
        select actions: ["view"]
        priority 200
        decide { abstain }
      end
      rule "放行" do
        select actions: ["view"]
        priority 100
        decide { allow }
      end
    RULES
    engine = build_engine(src)
    assert engine.evaluate(request).allowed?
  end

  def test_abstain_only_results_in_default_deny
    engine = build_engine("rule('x'){ select actions:['view']; decide { abstain } }")
    sink = PolicyEngine::Audit::MemorySink.new
    engine2 = PolicyEngine.from_source(
      "rule('x'){ select actions:['view']; decide { abstain } }", audit_sink: sink
    )
    assert engine2.evaluate(request).denied?
    assert sink.events.any? { |e| e.kind == "default_deny" }
  end

  def test_role_scoping
    src = "rule('x'){ select actions:['view'], roles:['attending']; decide { allow } }"
    engine = build_engine(src)
    assert engine.allowed?(request(roles: ["attending"]))
    assert engine.evaluate(request(roles: ["nurse"])).denied?
  end

  def test_group_narrows_selector_by_intersection
    src = <<~RULES
      group "病历", resources: ["medical_record"] do
        rule "查看" do
          select actions: ["view"], roles: ["attending"]
          decide { allow }
        end
      end
    RULES
    engine = build_engine(src)
    assert engine.allowed?(request(roles: ["attending"]))
    # 资源类型不在 group 作用域内：索引不到该规则，默认拒绝。
    assert engine.evaluate(request(resource_type: "lab_result", roles: ["attending"])).denied?
  end
end
