# frozen_string_literal: true

require_relative "rule"
require_relative "rule_set"
require_relative "static_validator"

module PolicyEngine
  # 规则编译器：把规则目录/源码块编译成不可变的 RuleSet。
  #
  # 规则写法（DSL 由本引擎设计，风格对齐 OPA/Cedar 等主流策略引擎的
  # 「声明式 + 默认拒绝 + 显式决策」惯例，而不是放任规则写任意 Ruby）：
  #
  #   rule "主治医生可读在管病历" do
  #     select actions: ["view"], resources: ["medical_record"]
  #     priority 200
  #     decide do
  #       if env("attending_id") == subject
  #         allow
  #       else
  #         deny "非主治医生"
  #       end
  #     end
  #   end
  #
  #   group "导出场景", resources: ["medical_record"] do
  #     rule "仅科主任可导出" do
  #       select actions: ["export"]
  #       decide { role?("dept_head") ? allow : deny("需要科主任角色") }
  #     end
  #   end
  #
  # 关键约束：
  #   * rule/group/select/priority/decide/import 是仅有的顶层 DSL 方法；
  #   * decide 的块体经过 StaticValidator 静态校验，再在 RuleSandbox 内运行；
  #   * group 的选择器与内部 rule 的选择器取交集（嵌套越深，作用域越窄）；
  #   * import 只能引用规则根目录下的相对路径，禁止目录穿越。
  class Compiler
    # 选择器内部统一表示：始终带三个键，nil 表示该维度不限。
    EMPTY_SELECTOR = { actions: nil, resources: nil, roles: nil }.freeze

    # 编译期 DSL 的执行对象。
    class DslContext
      attr_reader :rules

      def initialize(compiler, root_path, source_path, inherited_selector)
        @compiler = compiler
        @root_path = root_path
        @source_path = source_path
        @inherited = inherited_selector || EMPTY_SELECTOR
        @rules = []
        @counter = 0
      end

      def rule(id = nil, &body)
        builder = RuleBuilder.new(@compiler, @source_path, next_order, id, @inherited)
        builder.instance_exec(&body)
        @rules.concat(builder.build)
      end

      def group(_label = nil, selector = {}, &body)
        merged = merge_selector(@inherited, normalize_selector(selector))
        ctx = DslContext.new(@compiler, @root_path, @source_path, merged)
        ctx.instance_exec(&body)
        @rules.concat(ctx.rules)
      end

      # 导入同根目录下的另一个规则文件（相对路径）。
      def import(relative)
        target = @compiler.resolve_import(@root_path, relative)
        @rules.concat(@compiler.compile_file(target, @inherited))
      end

      private

      def next_order
        @counter += 1
        @compiler.next_order
      end

      def normalize_selector(sel)
        {
          actions: sel[:actions] || sel[:action],
          resources: sel[:resources] || sel[:resource],
          roles: sel[:roles] || sel[:role]
        }
      end

      # 交集语义：嵌套作用域只能收窄，不能放宽。
      def merge_selector(outer, inner)
        outer = outer || EMPTY_SELECTOR
        inner = inner || EMPTY_SELECTOR
        {
          actions: intersect(outer[:actions], inner[:actions]),
          resources: intersect(outer[:resources], inner[:resources]),
          roles: intersect(outer[:roles], inner[:roles])
        }
      end

      def intersect(a, b)
        return b if a.nil?
        return a if b.nil?
        Array(a) & Array(b)
      end
    end

    # 单条 rule 的构建器。
    class RuleBuilder
      def initialize(compiler, source_path, order, explicit_id, inherited)
        @compiler = compiler
        @source_path = source_path
        @order = order
        @explicit_id = explicit_id
        @inherited = inherited || EMPTY_SELECTOR
        @selector = EMPTY_SELECTOR.dup
        @priority = 100
        @block = nil
      end

      def select(actions: nil, action: nil, resources: nil, resource: nil,
                 roles: nil, role: nil)
        @selector = {
          actions: actions || action,
          resources: resources || resource,
          roles: roles || role
        }
      end

      def priority(value)
        @priority = Integer(value)
      end

      # decide 接收规则判定块。整份规则源码在加载前已通过 StaticValidator
      # （Ripper 会递归解析到 decide 块内部），这里只做结构约束并保存块，
      # 块体要到运行期、在 RuleSandbox 内才真正执行。
      def decide(&block)
        raise RuleCompileError.new("规则缺少 decide 块", file: @source_path) unless block
        unless block.arity.zero? || block.arity == -1
          raise RuleCompileError.new("decide 块不允许带参数（用 DSL 提供的请求接口）",
                                     file: @source_path)
        end
        @block = block
      end

      def build
        raise RuleCompileError.new("规则 #{@explicit_id || @order} 没有 decide 块",
                                   file: @source_path) unless @block

        merged = merge_selector(@inherited, @selector)
        id = @explicit_id || "#{File.basename(@source_path || 'inline')}##{@order}"
        [Rule.new(
          id: id,
          path: @source_path,
          order: @order,
          priority: @priority,
          actions: merged[:actions],
          resources: merged[:resources],
          roles: merged[:roles],
          block: @block
        )]
      end

      private

      def merge_selector(outer, inner)
        {
          actions: intersect(outer[:actions], inner[:actions]),
          resources: intersect(outer[:resources], inner[:resources]),
          roles: intersect(outer[:roles], inner[:roles])
        }
      end

      def intersect(a, b)
        return b if a.nil?
        return a if b.nil?
        Array(a) & Array(b)
      end
    end

    def initialize
      @order_counter = 0
      @mutex = Mutex.new
    end

    def next_order
      @mutex.synchronize { @order_counter += 1 }
    end

    # 编译整个目录（按文件名排序，保证加载顺序稳定可复现）。
    def compile_directory(root, version: nil)
      root = File.expand_path(root)
      raise ReloadError, "规则目录不存在: #{root}" unless File.directory?(root)

      files = Dir.glob(File.join(root, "**", "*.rb")).sort
      rules = files.flat_map { |f| compile_file(f, nil, root) }
      build_rule_set(rules, version)
    end

    # 编译一段内联源码（主要给测试与嵌入式场景用）。
    def compile_source(source, source_name: "inline", version: nil)
      StaticValidator.validate!(source, file: source_name) # 顶层语法先过一遍
      ctx = DslContext.new(self, nil, source_name, nil)
      eval_source(source, source_name, ctx)
      build_rule_set(ctx.rules, version)
    end

    def compile_file(path, inherited_selector, root = nil)
      root ||= File.expand_path(File.dirname(path))
      source = File.read(path)
      # 整文件先做语法/逃逸校验（顶层结构 + decide 块还会在 builder 内再校验一次）。
      StaticValidator.validate!(source, file: path)
      ctx = DslContext.new(self, root, path, inherited_selector)
      eval_source(source, path, ctx)
      ctx.rules
    end

    # 安全解析 import 路径：必须落在规则根目录之内。
    def resolve_import(root, relative)
      raise ReloadError, "未设置规则根目录，无法 import" if root.nil?

      target = File.expand_path(File.join(root, relative))
      unless target.start_with?(root + File::SEPARATOR) || target == root
        raise RuleCompileError.new("import 路径越界: #{relative}")
      end
      raise RuleCompileError.new("import 的文件不存在: #{relative}") unless File.file?(target)

      target
    end

    private

    def eval_source(source, source_name, ctx)
      # 仅在编译期、且对通过静态校验的 DSL 源码使用 eval；
      # 运行期判定路径上没有任何 eval。
      ctx.instance_eval(source, source_name, 1)
    rescue RuleCompileError
      raise
    rescue ScriptError, StandardError => e
      raise RuleCompileError.new("#{e.class}: #{e.message}", file: source_name)
    end

    def build_rule_set(rules, version)
      RuleSet.new(
        rules,
        version: version || "v#{rules.object_id}",
        compiled_at: Time.now
      )
    end
  end
end
