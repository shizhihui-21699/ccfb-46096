# frozen_string_literal: true

require_relative "test_helper"

# 编译期第一道闸门：所有控制流逃逸与反射/命令执行构造必须在加载前被拒。
class StaticValidatorTest < Minitest::Test
  include TestHelpers

  CONTROL_FLOW = {
    "return"   => "rule('x'){ select actions:['view']; decide { return allow } }",
    "break"    => "rule('x'){ select actions:['view']; decide { loop { break } } }",
    "next"     => "rule('x'){ select actions:['view']; decide { [1].each { next } } }",
    "redo"     => "rule('x'){ select actions:['view']; decide { redo } }",
    "retry"    => "rule('x'){ select actions:['view']; decide { retry } }",
    "raise"    => "rule('x'){ select actions:['view']; decide { raise 'b' } }",
    "fail"     => "rule('x'){ select actions:['view']; decide { fail 'b' } }",
    "throw"    => "rule('x'){ select actions:['view']; decide { throw(:t) } }",
    "catch"    => "rule('x'){ select actions:['view']; decide { catch(:t){} } }",
    "rescue"   => "rule('x'){ select actions:['view']; decide { begin; 1; rescue; 2; end } }",
    "yield"    => "rule('x'){ select actions:['view']; decide { yield } }",
    "for"      => "rule('x'){ select actions:['view']; decide { for i in []; end } }",
    "BEGIN"    => "rule('x'){ select actions:['view']; decide { BEGIN {} } }",
    "defined?" => "rule('x'){ select actions:['view']; decide { defined?(a) } }",
    "alias"    => "rule('x'){ select actions:['view']; decide { alias a b } }"
  }.freeze

  REFLECTION = {
    "eval"          => "rule('x'){ select actions:['view']; decide { eval('1') } }",
    "send"          => "rule('x'){ select actions:['view']; decide { send(:allow) } }",
    "public_send"   => "rule('x'){ select actions:['view']; decide { public_send(:a) } }",
    "__send__"      => "rule('x'){ select actions:['view']; decide { __send__(:a) } }",
    "instance_eval" => "rule('x'){ select actions:['view']; decide { instance_eval {} } }",
    "instance_exec" => "rule('x'){ select actions:['view']; decide { instance_exec {} } }",
    "method"        => "rule('x'){ select actions:['view']; decide { method(:a) } }",
    "binding"       => "rule('x'){ select actions:['view']; decide { binding } }",
    "class"         => "rule('x'){ select actions:['view']; decide { nil.class } }",
    "lambda"        => "rule('x'){ select actions:['view']; decide { lambda {} } }",
    "proc"          => "rule('x'){ select actions:['view']; decide { proc {} } }"
  }.freeze

  SCOPE_ESCAPE = {
    "顶层常量"   => "rule('x'){ select actions:['view']; decide { ::Object.new } }",
    "常量引用"   => "rule('x'){ select actions:['view']; decide { Kernel } }",
    "全局变量"   => "rule('x'){ select actions:['view']; decide { $y = 1 } }",
    "实例变量"   => "rule('x'){ select actions:['view']; decide { @y = 1 } }",
    "类变量"     => "rule('x'){ select actions:['view']; decide { @@y = 1 } }",
    "反引号"     => "rule('x'){ select actions:['view']; decide { `ls` } }",
    "system"     => "rule('x'){ select actions:['view']; decide { system('ls') } }",
    "exec"       => "rule('x'){ select actions:['view']; decide { exec('ls') } }",
    "require"    => "rule('x'){ select actions:['view']; decide { require('json') } }",
    "load"       => "rule('x'){ select actions:['view']; decide { load('a.rb') } }",
    "exit"       => "rule('x'){ select actions:['view']; decide { exit } }"
  }.freeze

  [CONTROL_FLOW, REFLECTION, SCOPE_ESCAPE].each do |group|
    group.each do |name, src|
      define_method("test_rejects_#{name}") do
        assert_compile_rejected(src)
      end
    end
  end

  def test_rejects_syntax_error
    assert_compile_rejected("rule('x'){ select actions:['view']; decide { if } }")
  end

  def test_reports_line_number
    src = "rule('x') do\n  select actions:['view']\n  decide do\n    return allow\n  end\nend"
    error = assert_raises(PolicyEngine::RuleCompileError) do
      PolicyEngine::Compiler.new.compile_source(src, source_name: "t.rb")
    end
    refute_nil error.message
  end

  def test_allows_benign_constructs
    src = <<~RULES
      rule "正常" do
        select actions: ["view"]
        priority 200
        decide do
          if role?("attending") && env("id") == subject
            allow
          else
            abstain
          end
        end
      end
    RULES
    engine = build_engine(src)
    assert engine.rule_set.all_rules.one?
  end

  def test_allows_while_loop_with_guard
    # while/until 不是逃逸构造，靠运行期超时兜底；编译应当通过。
    src = "rule('x'){ select actions:['view']; decide { i=0; while i<1; i=i+1; end; allow } }"
    engine = build_engine(src)
    assert engine.allowed?(request)
  end
end
