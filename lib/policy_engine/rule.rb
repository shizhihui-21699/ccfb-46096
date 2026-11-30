# frozen_string_literal: true

module PolicyEngine
  # 一条编译后的规则（不可变）。
  #
  #   id        规则唯一标识（显式给出或按 文件:序号 自动生成）
  #   path      来源文件路径（审计定位用）
  #   order     全局加载序号，决定同优先级下的稳定执行顺序
  #   priority  数值越大越先评估，默认 100
  #   actions   适用动作集合；nil 表示不限动作（全局规则）
  #   resources 适用资源类型集合；nil 表示不限资源
  #   roles     适用角色集合；nil 表示不限角色（运行期再按请求角色匹配）
  #   block     规则判定体，运行期在 RuleSandbox 内执行，返回 Decision 或弃权
  class Rule
    attr_reader :id, :path, :order, :priority, :actions, :resources, :roles, :block

    def initialize(id:, path:, order:, priority:, actions:, resources:, roles:, block:)
      @id = id.dup.freeze
      @path = path&.dup.freeze
      @order = order
      @priority = priority
      @actions = actions.nil? ? nil : Array(actions).map(&:freeze).freeze
      @resources = resources.nil? ? nil : Array(resources).map(&:freeze).freeze
      @roles = roles.nil? ? nil : Array(roles).map(&:freeze).freeze
      @block = block
      freeze
    end

    # 该规则是否与某次请求的动作/资源匹配（角色在运行期单独判断）。
    def matches?(request)
      (!@actions || @actions.include?(request.action)) &&
        (!@resources || @resources.include?(request.resource_type))
    end

    def role_scoped?
      !@roles.nil?
    end

    # 角色作用域规则：请求角色与规则角色有交集才评估。
    def role_match?(request)
      return true unless role_scoped?

      !(request.roles & @roles).empty?
    end
  end
end
