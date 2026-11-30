# frozen_string_literal: true

require "ripper"

module PolicyEngine
  # 规则静态校验器（编译期第一道闸门）。
  #
  # 思路（业界做受限 DSL 的通行做法）：先用 Ripper 把规则源码解析成 AST，
  # 在「执行任何一行规则代码之前」遍历 AST，拒绝一切能制造控制流逃逸或
  # 触及 Ruby 反射面的构造。运行期还有 RuleSandbox + Engine 兜底，形成纵深防御。
  #
  # 被禁止的构造分四类：
  #   1. 控制流逃逸：return / break / next / redo / retry / begin-rescue /
  #      raise / fail / throw / catch / yield / super / BEGIN / for …
  #   2. 反射与逃逸面：eval / send / class / method / binding / caller …
  #   3. 作用域突破：顶层常量(::K)、常量引用(K)、全局/类/实例变量、别名、defined?
  #   4. 命令执行与动态代码：反引号、xstring、system/exec/load/require/autoload …
  class StaticValidator
    # 以「裸方法调用」或「任意接收者方法调用」形式都禁止的方法名。
    DENY_METHODS = %w[
      eval instance_eval module_eval instance_exec
      send public_send __send__
      method instance_method singleton_method
      methods private_methods protected_methods singleton_methods public_methods
      define_method define_singleton_method
      class instance_class
      binding caller caller_locations
      instance_variable_get instance_variable_set instance_variables
      class_variable_get class_variable_set class_variables
      global_variables
      const_get const_set constants remove_const
      autoload load require require_relative
      raise fail throw catch
      system exec spawn fork
      `
    ].freeze

    # 仅裸调用就禁止（允许带接收者的同名无害方法，例如对象的 open?）。
    DENY_BARE_METHODS = %w[
      lambda proc
      loop
      at_exit trap
      exit exit! abort
      sleep
    ].freeze

    # AST 节点类型 → 拒绝原因。
    DENY_NODES = {
      # 显式控制流逃逸
      return: "return 不允许在规则中使用（会逃逸引擎判定方法）",
      break: "break 不允许在规则中使用",
      next: "next 不允许在规则中使用",
      redo: "redo 不允许在规则中使用",
      retry: "retry 不允许在规则中使用",
      # 异常吞没面
      begin: "begin/rescue/ensure 不允许在规则中使用（异常必须交由引擎统一处理）",
      rescue: "rescue 不允许在规则中使用",
      # 方法/块逃逸
      yield0: "yield 不允许在规则中使用",
      yield: "yield 不允许在规则中使用",
      # 作用域与元编程
      top_const_ref: "禁止使用顶层常量引用（::常量），规则只能使用 DSL 提供的接口",
      var_ref: nil, # 常量在 walk 时单独判断
      # 动态代码 / 命令执行
      xstring_literal: "禁止使用反引号执行外部命令",
      lambda: "禁止使用 lambda 字面量",
      for: "for 循环不允许在规则中使用",
      alias: "alias 不允许在规则中使用",
      undef: "undef 不允许在规则中使用",
      BEGIN: "BEGIN 块不允许在规则中使用",
      END: "END 块不允许在规则中使用",
      defined: "defined? 不允许在规则中使用"
    }.freeze

    attr_reader :violations

    def initialize(source, file: nil)
      @source = source
      @file = file
      @violations = []
    end

    # 返回通过/不通过；不通过时 violations 里带行号与原因。
    def validate
      sexp = Ripper.sexp(@source)
      if sexp.nil?
        # 语法错误：Ripper 返回 nil。收集具体的解析错误信息。
        collect_syntax_errors
        return false
      end
      walk(sexp)
      @violations.empty?
    end

    class << self
      def validate!(source, file: nil)
        v = new(source, file: file)
        ok = v.validate
        return true if ok

        first = v.violations.first
        raise RuleCompileError.new(first[:message], file: file, line: first[:line])
      end
    end

    # 自定义解析器：捕获 Ruby 2.6（无 #errors 方法）及以上版本的解析错误。
    class SyntaxProbe < Ripper::SexpBuilderPP
      attr_reader :parse_errors

      def initialize(source)
        super
        @parse_errors = []
      end

      def on_parse_error(message)
        @parse_errors << { line: lineno, message: message }
      end
    end

    private

    def collect_syntax_errors
      probe = SyntaxProbe.new(@source)
      probe.parse
      probe.parse_errors.each do |err|
        @violations << { line: err[:line],
                         message: "规则语法错误: #{err[:message].strip}" }
      end
      # 不同版本回调覆盖不全时的保底信息。
      @violations << { line: nil, message: "规则存在语法错误，无法解析" } if @violations.empty?
    end

    def walk(node)
      return unless node.is_a?(Array)

      type = node.first
      if type.is_a?(Symbol)
        reject_node(type, node)
        check_constant_ref(type, node)
        check_denied_call(type, node)
        check_variable_fields(type, node)
      end

      node.each { |child| walk(child) }
    end

    def reject_node(type, node)
      msg = DENY_NODES[type]
      return if msg.nil?

      @violations << { line: lineno(node), message: msg }
    end

    # 常量引用：[@const, "Kernel", ...] 出现在 var_ref 下即拒绝。
    def check_constant_ref(type, node)
      return unless type == :var_ref
      inner = node[1]
      return unless inner.is_a?(Array) && inner[0] == :@const

      name = inner[1]
      @violations << { line: lineno(node),
                       message: "禁止引用常量 #{name}，规则只能使用 DSL 提供的接口" }
    end

    # 方法调用检查：
    #   fcall   裸调用带括号/参数  method(:a)
    #   command 命令式裸调用       raise "x"
    #   vcall   裸词引用           binding / exit
    #   call    带接收者           nil.class（方法名在 node[3]，node[2] 是 @period）
    def check_denied_call(type, node)
      case type
      when :fcall
        name = node.dig(1, 1)
        deny_if_banned(name, node, bare: true)
      when :command
        name = node[1].is_a?(Array) ? node[1][1] : node[1]
        deny_if_banned(name, node, bare: true)
      when :vcall
        name = node.dig(1, 1)
        deny_if_banned(name, node, bare: true)
      when :call
        name = node[3].is_a?(Array) ? node[3][1] : node[3]
        deny_if_banned(name, node, bare: false)
      end
    end

    def deny_if_banned(name, node, bare:)
      return if name.nil?

      if DENY_METHODS.include?(name)
        @violations << { line: lineno(node),
                         message: "禁止调用方法 #{name}（反射/逃逸/命令执行面）" }
      elsif bare && DENY_BARE_METHODS.include?(name)
        @violations << { line: lineno(node),
                         message: "禁止在规则中直接调用 #{name}" }
      end
    end

    # 全局变量 $x、类变量 @@x、实例变量 @x 的赋值/引用一律拒绝。
    def check_variable_fields(type, node)
      return unless %i[var_field var_ref].include?(type)
      inner = node[1]
      return unless inner.is_a?(Array)

      case inner[0]
      when :@gvar
        @violations << { line: lineno(node),
                         message: "禁止使用全局变量 #{inner[1]}" }
      when :@cvar
        @violations << { line: lineno(node),
                         message: "禁止使用类变量 #{inner[1]}" }
      when :@ivar
        @violations << { line: lineno(node),
                         message: "禁止使用实例变量 #{inner[1]}" }
      end
    end

    # Ripper 叶子节点里带 [line, column]，尽力取一个行号。
    def lineno(node)
      node.grep(Array).each do |child|
        if child[0].is_a?(Symbol) && child[0].to_s.start_with?("@") &&
           child[2].is_a?(Array) && child[2][0].is_a?(Integer)
          return child[2][0]
        end
        found = lineno(child)
        return found if found
      end
      nil
    end
  end
end
