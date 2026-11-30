#!/usr/bin/env ruby
# frozen_string_literal: true

# 独立基准：在 N 条规则下测量单次判定耗时，验证「毫秒级」目标。
# 用法：ruby benchmarks/benchmark.rb [规则数，默认 3000]
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "policy_engine"

rule_count = (ARGV[0] || 3000).to_i
sink = PolicyEngine::Audit::NullSink.new

parts = rule_count.times.map do |i|
  <<~RULE
    rule "噪音#{i}" do
      select actions: ["noise_#{i % 64}"], resources: ["res_#{i % 64}"]
      decide { deny "噪音" }
    end
  RULE
end
parts << <<~RULE
  rule "目标" do
    select actions: ["view"], resources: ["medical_record"]
    priority 500
    decide do
      if role?("attending")
        allow
      else
        deny "需要 attending 角色"
      end
    end
  end
RULE

engine = PolicyEngine.from_source(parts.join("\n"), audit_sink: sink)
request = PolicyEngine::AccessRequest.new(
  action: "view", resource_type: "medical_record",
  subject: "D001", roles: ["attending"], env: { "attending_id" => "D001" }
)

# 预热（触发 JIT/缓存路径）
1000.times { engine.evaluate(request) }

iterations = 10_000
start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
iterations.times { engine.evaluate(request) }
elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start

samples = Array.new(1000) { engine.evaluate(request).duration_ms }.sort
puts "规则总数: #{engine.rule_set.all_rules.size}"
puts "命中候选: #{engine.rule_set.candidates(request).size} 条"
puts "迭代次数: #{iterations}"
puts "平均耗时: #{(elapsed / iterations * 1000).round(4)} ms/次"
puts "p50: #{samples[500].round(4)} ms   p95: #{samples[950].round(4)} ms   " \
     "p99: #{samples[990].round(4)} ms   max: #{samples.last.round(4)} ms"
