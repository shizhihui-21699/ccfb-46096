# frozen_string_literal: true

require_relative "test_helper"

# 运行期纵深防御：静态校验漏网的失控情况，由沙箱与引擎边界收敛为拒绝并留痕。
class EngineContainmentTest < Minitest::Test
  include TestHelpers

  def test_unauthorized_method_call_denied_with_audit
    sink = memory_sink
    engine = build_engine(
      "rule('x'){ select actions:['view']; decide { some_unknown_helper } }", sink
    )
    result = engine.evaluate(request)
    assert result.denied?
    assert sink.events.any? { |e| e.kind == "rule_error" }, "应记录 rule_error 审计"
  end

  def test_nil_class_method_rejected
    # .class 反射面在编译期即被静态校验拦截。
    assert_compile_rejected(
      "rule('x'){ select actions:['view']; decide { nil.class } }"
    )
  end

  def test_weird_return_values_denied
    sink = memory_sink
    %w[nil true 123 '"allow"' '[1]'].each do |literal|
      sink.clear
      engine = build_engine(
        "rule('x'){ select actions:['view']; decide { #{literal} } }", sink
      )
      result = engine.evaluate(request)
      assert result.denied?, "怪值 #{literal} 必须拒绝"
      assert sink.events.any? { |e| e.kind == "invalid_return" },
             "怪值 #{literal} 应记 invalid_return"
    end
  end

  def test_infinite_recursion_contained
    sink = memory_sink
    # dive 未定义会先触发 method_missing；用 while 模拟真正的栈/超时路径。
    engine = build_engine(
      "rule('x'){ select actions:['view']; decide { n=0; while true; n=n+1; end; allow } }",
      sink, timeout: 0.2
    )
    result = engine.evaluate(request)
    assert result.denied?
    assert sink.events.any? { |e| e.kind == "rule_timeout" }
  end

  def test_engine_never_raises_on_rule_failure
    sink = memory_sink
    engine = build_engine(
      "rule('x'){ select actions:['view']; decide { missing_thing } }", sink
    )
    # 关键契约：evaluate 不向外抛异常。
    result = nil
    assert_silent do
      result = engine.evaluate(request)
    end
    assert result.denied?
  end

  def test_audit_event_carries_rule_and_request_metadata
    sink = memory_sink
    engine = build_engine(
      "rule('myrule'){ select actions:['view']; decide { boom_now } }", sink
    )
    engine.evaluate(request(action: "view", subject: "D123", resource_id: "MR-9"))
    event = sink.events.find { |e| e.kind == "rule_error" }
    refute_nil event
    assert_equal "myrule", event.rule_id
    assert_equal "D123", event.subject
    assert_equal "MR-9", event.resource_id
    refute_nil event.error_class
  end

  def test_decision_sentinels_are_frozen_and_unique
    assert PolicyEngine::Decision::ALLOW.frozen?
    refute PolicyEngine::Decision::ALLOW.equal?(PolicyEngine::Decision::DENY)
    assert_nil PolicyEngine::Decision.coerce("ALLOW") # 字符串不是合法决策
    assert PolicyEngine::Decision::ALLOW.equal?(
      PolicyEngine::Decision.coerce(PolicyEngine::Decision::ALLOW)
    )
  end

  def test_access_request_is_frozen
    req = request(env: { "k" => "v" }, roles: ["a"])
    assert req.frozen?
    assert req.env.frozen?
    assert req.roles.frozen?
  end
end
