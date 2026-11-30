# frozen_string_literal: true

module PolicyEngine
  # 一次访问请求。刻意保持为「数据袋子」结构，字段含义由医院侧自行约定，
  # 引擎不绑定具体业务模型，便于从网关 / 拦截器 / 测试里统一构造。
  #
  #   action        动作，如 "view" / "print" / "export"（必需，非空字符串）
  #   resource_type 资源类型，如 "medical_record"（必需，非空字符串）
  #   resource_id   资源标识，如病历号（字符串，可空）
  #   subject       访问者标识，如医生工号
  #   roles         访问者角色集合（数组，内部会 freeze）
  #   env           其余只读上下文（科室、时间、患者归属等），Hash
  class AccessRequest
    attr_reader :action, :resource_type, :resource_id, :subject, :roles, :env

    def initialize(action:, resource_type:, resource_id: nil, subject: nil,
                   roles: [], env: nil)
      @action = String(action).dup.freeze
      @resource_type = String(resource_type).dup.freeze
      @resource_id = resource_id.nil? ? nil : resource_id.dup.freeze
      @subject = subject.nil? ? nil : subject.dup.freeze
      @roles = Array(roles).map { |r| r.dup.freeze }.freeze
      @env = (env || {}).freeze
      freeze
    end

    def role?(name)
      @roles.include?(name)
    end

    # 规则里最常用的判定入口：按 key 读取只读上下文。
    def [](key)
      @env[key]
    end
  end
end
