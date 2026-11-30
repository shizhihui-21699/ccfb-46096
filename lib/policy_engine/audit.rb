# frozen_string_literal: true

require "json"
require "time"
require "logger"

module PolicyEngine
  # 审计：任何一次「拒绝」以及规则异常，都必须留下结构化记录。
  #
  # 设计原则：
  # * 审计失败绝不允许反过来影响裁决——写日志抛异常只告警、不抛出；
  # * 记录的是脱敏后的标识（规则名、异常类、消息），不 dump 整个请求体；
  # * 多 sink 可并存（文件 + 上报），全部线程安全；
  # * 引擎默认挂载 NullSink，调用方在生产环境应替换为 JsonAuditSink 等。
  module Audit
    # 单条审计事件（不可变值对象）。
    class Event
      attr_reader :timestamp, :kind, :decision, :rule_id, :path,
                  :action, :resource_type, :resource_id, :subject,
                  :error_class, :message

      def initialize(kind:, decision:, rule_id:, path:, request:,
                     error_class: nil, message: nil, timestamp: Time.now)
        @timestamp = timestamp.utc
        @kind = kind
        @decision = decision
        @rule_id = rule_id
        @path = path
        @action = request&.action
        @resource_type = request&.resource_type
        @resource_id = request&.resource_id
        @subject = request&.subject
        @error_class = error_class
        @message = message
        freeze
      end

      def to_h
        {
          ts: @timestamp.iso8601(3),
          kind: @kind,
          decision: @decision,
          rule_id: @rule_id,
          rule_path: @path,
          action: @action,
          resource_type: @resource_type,
          resource_id: @resource_id,
          subject: @subject,
          error_class: @error_class,
          message: @message
        }
      end

      def to_json(*args)
        to_h.to_json(*args)
      end
    end

    # 空实现：什么都不记录（仅测试或显式选择时使用）。
    class NullSink
      def call(_event); end
    end

    # JSON Lines：每行一个 JSON 对象，append 写文件，带互斥锁。
    class JsonAuditSink
      def initialize(path)
        @path = path
        @mutex = Mutex.new
      end

      def call(event)
        @mutex.synchronize do
          File.open(@path, "a") { |f| f.write(event.to_json) && f.write("\n") }
        end
        nil
      rescue StandardError => e
        # 最后防线：写审计本身坏了，落到 stderr，绝不冒泡改变裁决。
        warn "[PolicyEngine] audit write failed: #{e.class}: #{e.message}"
      end
    end

    # 内存 sink：测试与演练时直接断言记录内容。
    class MemorySink
      attr_reader :events

      def initialize
        @mutex = Mutex.new
        @events = []
      end

      def call(event)
        @mutex.synchronize { @events << event }
        nil
      end

      def clear
        @mutex.synchronize { @events.clear }
      end

      def denials
        @mutex.synchronize { @events.select { |e| e.decision == "DENY" }.dup }
      end
    end

    @mutex = Mutex.new
    @sink = NullSink.new

    class << self
      def sink
        @mutex.synchronize { @sink }
      end

      def sink=(new_sink)
        @mutex.synchronize { @sink = new_sink }
      end

      # 统一入口：构造事件并安全投递。任何 sink 异常都被吞掉（只 warn）。
      def emit(kind:, decision:, rule: nil, request: nil, error: nil, message: nil)
        event = Event.new(
          kind: kind,
          decision: decision,
          rule_id: rule&.id,
          path: rule&.path,
          request: request,
          error_class: error ? error.class.name : nil,
          message: message || (error && error.message)
        )
        begin
          sink.call(event)
        rescue StandardError => e
          warn "[PolicyEngine] audit sink raised: #{e.class}: #{e.message}"
        end
        event
      end

      # EvaluationContext#log 的落点：规则主动写的说明性 note。
      def record_note(rule, request, message)
        emit(kind: "rule_note", decision: "NOTE", rule: rule,
             request: request, message: String(message))
      end
    end
  end
end
