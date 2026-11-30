# frozen_string_literal: true

module PolicyEngine
  # 引擎自身的错误基类。注意：规则块内部抛出的任何异常都不会被提升为本类，
  # 而是在引擎边界被统一捕获并转换为「拒绝 + 审计记录」。
  class Error < StandardError; end

  # 规则源码在加载/编译期未通过静态校验（含语法错误、禁用构造、逃逸关键字等）。
  class RuleCompileError < Error
    attr_reader :file, :line

    def initialize(message, file: nil, line: nil)
      @file = file
      @line = line
      loc = [file, line].compact.join(":")
      super(loc.empty? ? message : "#{loc}: #{message}")
    end
  end

  # 规则目录/热加载过程中的配置或文件系统错误。
  class ReloadError < Error; end
end
