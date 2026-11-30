#!/usr/bin/env ruby
# frozen_string_literal: true

# 端到端演示：
#   1. 从 examples/rules 加载规则并热加载
#   2. 演示正常放行/拒绝
#   3. 演示攻击规则（控制流逃逸/怪值）如何被收敛为拒绝并写审计
#
# 用法：ruby examples/demo.rb
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "policy_engine"
require "tmpdir"

sink = PolicyEngine::Audit::MemorySink.new
engine, reloader = PolicyEngine.build(
  rules_dir: File.expand_path("rules", __dir__),
  audit_sink: sink,
  auto_reload: true
)

def line(title)
  puts "\n== #{title} =="
end

line "正常访问判定"
scenarios = [
  ["主治医生看自己在管病历", "view", "attending", { "attending_id" => "D001" }, true],
  ["主治医生看他人病历",     "view", "attending", { "attending_id" => "D999" }, false],
  ["科主任导出本科室病历",   "export", "dept_head",
   { "owner_department" => "cardio", "doctor_department" => "cardio" }, true],
  ["普通医生导出病历",       "export", "attending", {}, false]
]
scenarios.each do |label, action, role, env, _expected|
  req = PolicyEngine::AccessRequest.new(
    action: action, resource_type: "medical_record",
    subject: "D001", roles: [role], env: env
  )
  r = engine.evaluate(req)
  puts "  %-26s => %s（%s）" % [label, r.allowed? ? "放行" : "拒绝", r.reason]
end

line "攻击规则：控制流逃逸与怪值都按拒绝处理"
attack_sources = {
  "return 逃逸"  => "rule('atk'){ select actions:['view']; decide { return allow } }",
  "raise 逃逸"   => "rule('atk'){ select actions:['view']; decide { raise 'x' } }",
  "eval 反射"    => "rule('atk'){ select actions:['view']; decide { eval('1') } }",
  "怪值 nil"     => "rule('atk'){ select actions:['view']; decide { nil } }",
  "怪值 字符串"  => "rule('atk'){ select actions:['view']; decide { 'allow' } }"
}
req = PolicyEngine::AccessRequest.new(action: "view", resource_type: "medical_record")
attack_sources.each do |name, src|
  sink.clear
  begin
    atk_engine = PolicyEngine.from_source(src, audit_sink: sink)
    result = atk_engine.evaluate(req)
    puts "  %-14s => %s [审计: %s]" % [name, result.allowed? ? "放行!!!" : "拒绝",
                                       sink.events.map(&:kind).join(",")]
  rescue PolicyEngine::RuleCompileError
    puts "  %-14s => 编译期拒绝（规则未加载）" % name
  end
end

line "热加载：修改规则文件后原子替换"
puts "  当前版本: #{reloader.version}，规则数: #{engine.rule_set.all_rules.size}"
puts "  生产中调用 reloader.load! 即可重编译；失败会保留旧版本并记录 reload_failed。"

line "审计留痕（本次内存 sink 摘要）"
sink.events.first(5).each do |e|
  puts "  #{e.kind.ljust(16)} #{e.decision.ljust(6)} #{e.rule_id || '-'} " \
       "#{e.error_class || ''} #{e.message || ''}"
end
reloader.stop
