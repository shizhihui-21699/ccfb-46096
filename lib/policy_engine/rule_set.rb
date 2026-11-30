# frozen_string_literal: true

module PolicyEngine
  # 一次编译产物：全部规则 + 预构建的选择器索引。
  #
  # 性能要点（几千条规则仍要毫秒级）：
  #   * 编译期按维度建哈希，运行期用固定 4 次哈希读取拼出候选，O(候选数)，
  #     与规则总量解耦——不会每次请求线性扫描全部规则；
  #   * 候选在编译期按 priority 降序、order 升序排好，运行期零排序；
  #   * 角色过滤、块执行只发生在「少量候选」上；
  #   * 热加载采用「整体编译成功后原子替换」，读路径无锁；
  #   * 本对象完全 freeze，编译后不可变，天然线程安全。
  #
  # 维度匹配语义（动作、资源两个维度相互独立）：
  #   一条规则命中请求 [a, r]，当且仅当
  #     (规则.actions 为空 或 包含 a) 且 (规则.resources 为空 或 包含 r)
  #   因此候选 = 精确键 + 动作通配 + 资源通配 + 双向通配(全局) 四类之和。
  class RuleSet
    attr_reader :version, :compiled_at, :all_rules, :global_rules

    def initialize(rules, version:, compiled_at:)
      @all_rules = rules.freeze
      @version = version
      @compiled_at = compiled_at
      @globals = rules.select { |r| r.actions.nil? && r.resources.nil? }
                      .sort_by { |r| [-r.priority, r.order] }
                      .freeze
      @index = build_index(rules)
      freeze
    end

    # 固定 4 次哈希读取 + 一次去重排序（结果在编译期已分别排好）。
    # 不做任何运行期写入，可在冻结对象上安全并发调用。
    def candidates(request)
      a = request.action
      r = request.resource_type
      merged = []
      merged.concat(@index[:exact][[a, r]])
      # 只限定资源的规则：按请求资源 r 取（动作维度通配）
      merged.concat(@index[:action_wild][r])
      # 只限定动作的规则：按请求动作 a 取（资源维度通配）
      merged.concat(@index[:resource_wild][a])
      merged.concat(@globals)
      merged.uniq(&:object_id)
            .sort_by! { |rule| [-rule.priority, rule.order] }
    end

    private

    def build_index(rules)
      exact = Hash.new { |h, k| h[k] = [] }
      action_wild = Hash.new { |h, k| h[k] = [] } # 只限定资源，动作维度通配
      resource_wild = Hash.new { |h, k| h[k] = [] } # 只限定动作，资源维度通配

      rules.each do |rule|
        if rule.actions.nil? && rule.resources.nil?
          next # 全局规则走 @globals
        elsif rule.actions && rule.resources
          rule.actions.each do |a|
            rule.resources.each { |r| exact[[a, r]] << rule }
          end
        elsif rule.actions # 只限定动作：对任意资源生效
          rule.actions.each { |a| resource_wild[a] << rule }
        else # 只限定资源：对任意动作生效
          rule.resources.each { |r| action_wild[r] << rule }
        end
      end

      {
        exact: freeze_index(exact),
        action_wild: freeze_index(action_wild),
        resource_wild: freeze_index(resource_wild)
      }
    end

    def freeze_index(hash)
      hash.each_value { |list| list.sort_by! { |r| [-r.priority, r.order] }.freeze }
      hash.default = EMPTY
      hash.freeze
    end

    EMPTY = [].freeze
  end
end
