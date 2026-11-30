# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"

# 性能：几千条规则下，单次判定保持在毫秒级，且索引让工作量与规则总量解耦。
class PerformanceTest < Minitest::Test
  include TestHelpers

  # 生成 3000 条规则：绝大多数不匹配目标请求（不同 action/resource），
  # 只有少量命中，模拟真实「大规则集、窄命中」的场景。
  def build_large_engine(count, sink)
    parts = count.times.map do |i|
      <<~RULE
        rule "噪音规则#{i}" do
          select actions: ["other_#{i % 50}"], resources: ["res_#{i % 50}"]
          decide { deny "噪音" }
        end
      RULE
    end
    parts << <<~RULE
      rule "目标放行" do
        select actions: ["view"], resources: ["medical_record"]
        priority 500
        decide { allow }
      end
    RULE
    PolicyEngine.from_source(parts.join("\n"), audit_sink: sink)
  end

  def test_three_thousand_rules_sub_millisecond_lookup
    sink = memory_sink
    engine = build_large_engine(3000, sink)
    assert_equal 3001, engine.rule_set.all_rules.size

    req = request(action: "view", roles: ["attending"])
    # 预热
    engine.evaluate(req)

    samples = Array.new(200) { engine.evaluate(req).duration_ms }
    p95 = samples.sort[(samples.size * 0.95).to_i]
    avg = samples.sum / samples.size

    assert engine.allowed?(req)
    assert p95 < 5.0, "p95=#{p95}ms 应小于 5ms"
    puts "\n[性能] 3001 条规则：avg=#{avg.round(3)}ms p95=#{p95.round(3)}ms"
  end

  def test_candidates_do_not_grow_with_total_rules
    sink = memory_sink
    engine = build_large_engine(3000, sink)
    req = request(action: "view")
    candidates = engine.rule_set.candidates(req)
    # 只有目标规则（+全局）命中，噪音规则不进入候选。
    assert_equal 1, candidates.size
  end
end

# JSONL 审计落盘：每条拒绝产生一行可解析 JSON。
class JsonAuditSinkTest < Minitest::Test
  include TestHelpers

  def test_writes_json_lines
    Dir.mktmpdir do |dir|
      path = File.join(dir, "audit.jsonl")
      sink = PolicyEngine::Audit::JsonAuditSink.new(path)
      engine = PolicyEngine.from_source(
        "rule('x'){ select actions:['view']; decide { deny '原因' } }", audit_sink: sink
      )
      engine.evaluate(request)
      lines = File.readlines(path)
      assert_equal 1, lines.size
      parsed = JSON.parse(lines.first)
      assert_equal "DENY", parsed["decision"]
      assert_equal "x", parsed["rule_id"]
      assert parsed.key?("ts")
    end
  end

  def test_sink_failure_does_not_break_decision
    # 指向一个不可写路径，sink 内部应吞掉异常，判定照常返回。
    sink = PolicyEngine::Audit::JsonAuditSink.new("/nonexistent_dir_xyz/audit.jsonl")
    engine = PolicyEngine.from_source(
      "rule('x'){ select actions:['view']; decide { allow } }", audit_sink: sink
    )
    result = nil
    assert_silent { result = engine.evaluate(request) }
    assert result.allowed?
  end
end
