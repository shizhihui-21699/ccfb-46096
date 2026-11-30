# frozen_string_literal: true

require_relative "test_helper"
require "tmpdir"
require "fileutils"

# 热加载：成功才替换、失败保留旧版本、版本递增、目录穿越防护。
class ReloaderTest < Minitest::Test
  include TestHelpers

  RULE_V1 = <<~RULES
    rule "v1" do
      select actions: ["view"]
      decide { allow }
    end
  RULES

  RULE_V2 = <<~RULES
    rule "v2" do
      select actions: ["view"]
      decide { deny "v2 收紧" }
    end
  RULES

  def with_rules_dir
    Dir.mktmpdir("pe_rules") do |dir|
      File.write(File.join(dir, "policy.rb"), RULE_V1)
      yield dir
    end
  end

  def test_initial_load
    with_rules_dir do |dir|
      sink = memory_sink
      engine = PolicyEngine::Engine.new(audit_sink: sink)
      reloader = PolicyEngine::Reloader.new(root: dir, engine: engine, audit_sink: sink)
      reloader.load!
      assert engine.allowed?(request)
      assert_equal 1, reloader.version
    end
  end

  def test_hot_swap_atomically
    with_rules_dir do |dir|
      sink = memory_sink
      engine = PolicyEngine::Engine.new(audit_sink: sink)
      reloader = PolicyEngine::Reloader.new(root: dir, engine: engine, audit_sink: sink)
      reloader.load!
      assert engine.allowed?(request)

      File.write(File.join(dir, "policy.rb"), RULE_V2)
      reloader.load!
      assert engine.evaluate(request).denied?
      assert_equal 2, reloader.version
      assert_nil reloader.last_error
    end
  end

  def test_bad_rules_keep_old_version
    with_rules_dir do |dir|
      sink = memory_sink
      engine = PolicyEngine::Engine.new(audit_sink: sink)
      reloader = PolicyEngine::Reloader.new(root: dir, engine: engine, audit_sink: sink)
      reloader.load!
      good_set = engine.rule_set

      File.write(File.join(dir, "policy.rb"),
                 "rule('bad'){ select actions:['view']; decide { return allow } }")
      result = reloader.load!
      assert_nil result
      refute_nil reloader.last_error
      # 旧规则集仍在线，继续放行。
      assert_same good_set, engine.rule_set
      assert engine.allowed?(request)
      assert_equal 1, reloader.version
    end
  end

  def test_import_path_traversal_rejected
    Dir.mktmpdir("pe_rules") do |dir|
      File.write(File.join(dir, "policy.rb"), 'import "../../etc/passwd.rb"')
      compiler = PolicyEngine::Compiler.new
      assert_raises(PolicyEngine::RuleCompileError) do
        compiler.compile_directory(dir)
      end
    end
  end

  def test_nested_groups_merge_selectors
    Dir.mktmpdir("pe_rules") do |dir|
      File.write(File.join(dir, "nested.rb"), <<~RULES)
        group "外层", resources: ["medical_record"] do
          group "内层", actions: ["view"] do
            rule "叶子" do
              select roles: ["attending"]
              decide { allow }
            end
          end
        end
      RULES
      rs = PolicyEngine::Compiler.new.compile_directory(dir)
      rule = rs.all_rules.first
      assert_equal ["view"], rule.actions
      assert_equal ["medical_record"], rule.resources
      assert_equal ["attending"], rule.roles
    end
  end

  # 后台轮询线程：等待条件成立（带超时），而不是依赖固定 sleep，避免 flaky。
  def test_background_polling_detects_change
    Dir.mktmpdir("pe_rules") do |dir|
      f = File.join(dir, "policy.rb")
      File.write(f, RULE_V1)
      sink = memory_sink
      engine = PolicyEngine::Engine.new(audit_sink: sink)
      reloader = PolicyEngine::Reloader.new(root: dir, engine: engine,
                                            poll_interval: 0.05, audit_sink: sink)
      reloader.load!
      reloader.start
      assert engine.allowed?(request)

      File.write(f, RULE_V2)
      wait_until(3.0) { engine.evaluate(request).denied? }
      assert engine.evaluate(request).denied?
      assert_equal 2, reloader.version
    ensure
      reloader&.stop
    end
  end

  private

  def wait_until(timeout)
    deadline = Time.now + timeout
    loop do
      return if yield
      break if Time.now >= deadline

      sleep 0.05
    end
    raise "等待条件在 #{timeout}s 内未成立"
  end
end
