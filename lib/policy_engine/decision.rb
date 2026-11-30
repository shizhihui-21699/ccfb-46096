# frozen_string_literal: true

module PolicyEngine
  # 决策「哨兵」对象。
  #
  # 规则只能通过 DSL 提供的 allow / deny / abstain 三个方法拿到这些对象，
  # 且实例冻结、常量冻结，规则无法伪造或就地篡改。引擎在收口时用对象同一性
  # （equal?）而不是布尔/字符串去判定结果——规则返回任何其它值（nil、true、
  # 字符串、自定义对象……）都视为「怪值」，按拒绝处理并记录审计。
  #
  # 这是整个引擎安全模型的基石：不存在「真值即放行」这种可被意外值满足的口子。
  class Decision
    attr_reader :name

    def initialize(name)
      @name = name
      freeze
    end

    def allow?
      equal?(ALLOW)
    end

    def deny?
      equal?(DENY)
    end

    def abstain?
      equal?(ABSTAIN)
    end

    def to_s
      "#<Decision #{@name}>"
    end
    alias inspect to_s

    # 三枚唯一实例，冻结后挂到常量上。常量本身在文件末尾被 freeze。
    ALLOW = new("ALLOW")
    DENY = new("DENY")
    ABSTAIN = new("ABSTAIN")

    # 只有这三枚对象是「合法决策」。
    VALID = [ALLOW, DENY, ABSTAIN].freeze

    class << self
      # 把规则块的原始返回值规范化为 Decision。
      # 返回 nil 表示该值不是合法决策（调用方必须按拒绝处理）。
      def coerce(value)
        value if VALID.any? { |d| d.equal?(value) }
      end
    end
  end
end
