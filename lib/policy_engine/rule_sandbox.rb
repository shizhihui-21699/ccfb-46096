# frozen_string_literal: true

module PolicyEngine
  # 规则块运行期的执行对象（空白石板 / blank slate）。
  #
  # 为什么继承 BasicObject 而不是 Object：
  #   Object 上挂着 class / send / instance_eval / method / tap … 一大堆反射
  #   与逃逸方法。BasicObject 几乎什么都不带，规则能调用的方法只剩我们显式
  #   委托给 EvaluationContext 的白名单。
  #
  # 纵深防御（三层缺一不可）：
  #   1. 编译期 StaticValidator 已拒绝逃逸构造与反射方法；
  #   2. 此处 method_missing 对任何未授权方法一律抛 SandboxViolation，
  #      不向全局方法表回退，规则摸不到 Kernel/Object；
  #   3. Engine 在边界统一 rescue，任何逃逸/异常都收敛成「拒绝 + 审计」。
  #
  # 块内的 self 就是本对象，所以规则里写的 action、role?(...)、allow 等
  # 全部走白名单；写 `eval`、`::Object`、`$x` 之类要么编译期被拦，
  # 要么在这里抛 SandboxViolation。
  class RuleSandbox < BasicObject
    # 沙箱主动拒绝时抛出，由 Engine 捕获并记为规则错误。
    class SandboxViolation < ::StandardError; end

    # 显式开放给规则的方法白名单（对应 EvaluationContext 的公开只读接口）。
    PERMITTED = %i[
      action resource_type resource_id subject roles role? env
      allow deny abstain next_rule
      numeric? now log request
    ].freeze

    def initialize(evaluation_context)
      @__ctx__ = evaluation_context
      # 不在此 freeze：BasicObject 没有 freeze 方法，会落入 method_missing。
      # 本对象除指向（已冻结的）上下文的 @__ctx__ 外没有任何可变状态，
      # 且规则无法写入实例变量（@ivar 已被 StaticValidator 禁止），天然不可变。
    end

    # 规则块的统一入口。
    def __run__(block)
      instance_exec(&block)
    end

    # 白名单方法委托给上下文对象。
    PERMITTED.each do |m|
      define_method(m) do |*args, &blk|
        # 规则不允许再传 block 给白名单方法（避免把逃逸闭包带进上下文）。
        if blk
          ::Kernel.raise SandboxViolation, "规则方法 #{m} 不接受代码块"
        end
        @__ctx__.public_send(m, *args)
      end
    end

    # 任何未在白名单内的方法调用：一律拒绝，不回退到全局/Kernel。
    def method_missing(name, *_args)
      ::Kernel.raise SandboxViolation, "规则中调用了未授权的方法或变量: #{name}"
    end

    # 配合 method_missing，明确表态「不响应」任何未授权方法。
    def respond_to_missing?(_name, _include_private = false)
      false
    end

    # BasicObject 本身仍带极少方法。处理策略：
    #   * instance_eval 显式移除（规则不需要，且是逃逸面）；
    #   * __send__ / send 用 define_method 重写为「永远拒绝」（define_method
    #     不会触发 undef/重定义告警，也不影响解释器内部走的底层 C 通道），
    #     在运行期纵深上彻底封死「按名字调用任意方法」；
    #   * instance_exec 保留（引擎 __run__ 运行规则块依赖它），规则源码
    #     无法显式调用：StaticValidator 已把 instance_exec 列入黑名单；
    #   * == / != / ! / equal? / __id__ 是基础设施，保留，规则无法据此逃逸。
    undef_method :instance_eval

    # 显式封死所有 send 形态。用全限定异常，因为 BasicObject 不含 Kernel#raise。
    define_method(:send) do |*_args|
      ::Kernel.raise SandboxViolation, "规则中禁止使用 send / __send__"
    end
    define_method(:__send__) do |*_args|
      ::Kernel.raise SandboxViolation, "规则中禁止使用 send / __send__"
    end
    private :send
  end
end
