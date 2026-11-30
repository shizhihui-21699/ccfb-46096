# 正常规则示例：病历访问基线策略
# 规则只能使用 DSL：rule/group/select/priority/decide/import
# decide 块内只能用沙箱白名单接口（action/role?/env/allow/deny/abstain ...）
#
# 裁决语义：deny-overrides（任一规则显式 deny 即拒绝），
# 没有任何规则显式 allow 时由引擎默认拒绝——所以这里不写「全局 deny」，
# 否则它会否决所有放行规则。

group "病历查看", resources: ["medical_record"] do
  rule "主治医生可读在管病历" do
    select actions: ["view"], roles: ["attending"]
    priority 200
    decide do
      if env("attending_id") == subject
        allow
      else
        deny "非该病历主治医生"
      end
    end
  end

  rule "科主任可看本科室全部病历" do
    select actions: ["view"], roles: ["dept_head"]
    priority 150
    decide do
      if env("owner_department") == env("doctor_department")
        allow
      else
        abstain
      end
    end
  end

  # 注意：这里不写「无条件兜底 deny」。在 deny-overrides 语义下，一条作用域内
  # 永远 deny 的规则会否决上面所有 allow。兜底由引擎完成——没有任何规则显式
  # allow 时，evaluate 自动返回默认拒绝并写审计。需要「带原因的拒绝」时，应
  # 写成带条件的 deny（如下面导出规则），而不是无条件 deny。
end

group "病历导出", resources: ["medical_record"] do
  rule "仅科主任可导出" do
    select actions: ["export"]
    priority 300
    decide do
      if role?("dept_head")
        allow
      else
        deny "导出需要科主任角色"
      end
    end
  end
end
