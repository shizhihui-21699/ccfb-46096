# frozen_string_literal: true

require_relative "compiler"

module PolicyEngine
  # 热加载器：监听规则目录，变化时整体重编译并原子替换引擎中的规则集。
  #
  # 可靠性约定：
  #   * 「先编译、后替换」——新规则集任何一条编译失败，旧集合继续在线服务，
  #     失败原因经审计/回调暴露，绝不出现规则真空或半成品；
  #   * 每次成功加载生成单调递增版本号，便于审计与回滚定位；
  #   * 轮询线程可显式启停，守护线程不阻止进程退出；
  #   * 检测用 mtime + 文件指纹，避免频繁抖动导致的重复编译（去抖）。
  class Reloader
    attr_reader :root, :engine, :version, :last_error, :last_loaded_at

    def initialize(root:, engine:, poll_interval: 1.0, audit_sink: nil,
                   on_change: nil)
      @root = File.expand_path(root)
      @engine = engine
      @poll_interval = poll_interval
      @on_change = on_change
      @mutex = Mutex.new
      @cond = ConditionVariable.new
      @version = 0
      @last_error = nil
      @last_loaded_at = nil
      @thread = nil
      @stopped = true
      @baseline = nil
      Audit.sink = audit_sink if audit_sink
    end

    # 首次/手动加载：编译并装载初始规则集。
    def load!
      compile_and_swap
    end

    # 启动后台轮询线程。
    def start
      @mutex.synchronize do
        return @thread if @thread&.alive?

        @stopped = false
        @thread = Thread.new { run_loop }
        @thread.abort_on_exception = false
        @thread.report_on_exception = false if @thread.respond_to?(:report_on_exception=)
        @thread
      end
    end

    def stop
      @mutex.synchronize do
        @stopped = true
        @cond.broadcast
      end
      @thread&.join(@poll_interval + 1)
    end

    # 立即唤醒一次轮询（用于测试或外部已知变更时缩短感知延迟）。
    def poke
      @mutex.synchronize { @cond.broadcast }
    end

    # 计算当前目录指纹：文件路径 + mtime + 大小 + 内容哈希。
    # 纳入内容哈希是为了规避文件系统秒级 mtime 粒度下「同秒多次修改」漏检。
    def fingerprint
      require "digest"
      files = Dir.glob(File.join(@root, "**", "*.rb")).sort
      digest = files.map do |f|
        content_hash = Digest::SHA256.file(f).hexdigest
        "#{f}:#{File.mtime(f).to_f}:#{File.size(f)}:#{content_hash}"
      end.join("|")
      Digest::SHA256.hexdigest(digest)
    rescue StandardError
      "error-#{object_id}"
    end

    private

    def run_loop
      # 基线在循环内、持锁读取，保证与 stop/poke 的状态变更不会交错丢失。
      @mutex.synchronize do
        until @stopped
          # 可被 stop/poke 即时唤醒的定时等待，避免裸 sleep 的调度盲区。
          @cond.wait(@mutex, @poll_interval)
          next if @stopped

          current = fingerprint
          next if current == @baseline

          @baseline = current
          @mutex.unlock
          begin
            compile_and_swap
          ensure
            @mutex.lock
          end
        end
      end
    rescue StandardError => e
      # 轮询线程自身绝不能因意外崩溃而静默消失。
      @mutex.synchronize { @last_error = e }
      Audit.emit(kind: "reloader_error", decision: "NOTE",
                 message: "热加载轮询异常: #{e.class}: #{e.message}")
      retry unless @mutex.synchronize { @stopped }
    end

    def compile_and_swap
      new_version = nil
      new_set = nil
      @mutex.synchronize do
        @version += 1
        new_version = @version
      end

      compiler = Compiler.new
      new_set = compiler.compile_directory(@root, version: "rules-#{new_version}")

      @engine.replace_rule_set(new_set)
      @mutex.synchronize do
        @last_error = nil
        @last_loaded_at = Time.now
        # 以成功加载后的目录指纹为新基线，避免同一变更被重复编译。
        @baseline = fingerprint
      end
      Audit.emit(kind: "reload_success", decision: "NOTE",
                 message: "规则集已热加载 #{new_set.version}，共 #{new_set.all_rules.length} 条")
      @on_change&.call(new_set)
      new_set
    rescue RuleCompileError, ReloadError => e
      # 编译失败：保留旧规则集，记录错误，等待下一次修正后再加载。
      @mutex.synchronize { @last_error = e }
      Audit.emit(kind: "reload_failed", decision: "NOTE", error: e,
                 message: "规则集热加载失败，继续使用旧版本: #{e.message}")
      @mutex.synchronize { @version -= 1 } # 版本号不被失败加载占用
      nil
    end
  end
end
