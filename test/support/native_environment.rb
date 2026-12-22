# frozen_string_literal: true

require "open3"
require "etc"
require "fileutils"
require "securerandom"

module HkdfGuardTest
  # Which provisioned service the native integration tests run against, as the .NET tests decide it:
  # HKDFGUARD_TEST_SERVICE when set (never skipped: setting it means the tests must run); otherwise,
  # on macOS, the shared test KEK when the installed library is there and its hkdfguard tool doesn't
  # report the KEK absent. Linux and Windows need the variable until their loaders are ported.
  module NativeEnvironment
    SERVICE_VARIABLE = "HKDFGUARD_TEST_SERVICE"
    OTHER_SERVICE_VARIABLE = "HKDFGUARD_TEST_SERVICE_OTHER"
    DEFAULT_SERVICE = "com.hkdfguard.integration.test.221"
    UNPROVISIONED_SERVICE = "hkdfguard.integrationtest.unprovisioned"
    # The first call from a new ruby binary can wait on a keychain dialog ("Always Allow").
    NATIVE_CALL_TIMEOUT = 60

    module_function

    def mac_os? = RbConfig::CONFIG["host_os"].include?("darwin")

    # [service, skip_reason]
    def resolve
      @resolve ||= begin
        explicit = ENV.fetch(SERVICE_VARIABLE, "")
        if !explicit.empty? then [explicit, nil]
        elsif mac_os? then resolve_mac_os
        else
          [nil, "Set #{SERVICE_VARIABLE} to a service provisioned with hkdfguard to run native integration tests."]
        end
      end
    end

    def other_service = ENV.fetch(OTHER_SERVICE_VARIABLE, "").then { _1.empty? ? UNPROVISIONED_SERVICE : _1 }

    def installed_mac_library
      loader = HkdfGuard::Native::Interop::MacOs::Loader
      [loader::SYSTEM_PATH, loader.user_path(Dir.home)].find { File.exist?(_1) }
    end

    def resolve_mac_os
      library = installed_mac_library
      return [nil, "The native KMS library is not installed."] unless library

      tool = File.join(File.dirname(library), "hkdfguard")
      return [DEFAULT_SERVICE, nil] unless File.executable?(tool)

      output, status = Open3.capture2e(tool, "status", "--service-name", DEFAULT_SERVICE)
      if status.success? && output.include?("kek: absent")
        return [nil, "The test KEK '#{DEFAULT_SERVICE}' is not provisioned. Run hkdfguard provision --service-name " \
                     "#{DEFAULT_SERVICE}, or set #{SERVICE_VARIABLE} to a provisioned service."]
      end

      [DEFAULT_SERVICE, nil]
    rescue SystemCallError
      [DEFAULT_SERVICE, nil]
    end

    # Runs a native call that may wait on a keychain dialog, failing rather than hanging.
    def within_timeout(service, seconds = NATIVE_CALL_TIMEOUT)
      result = nil
      thread = Thread.new { result = yield }
      thread.report_on_exception = false
      return thread.value && result if thread.join(seconds)

      raise Minitest::Assertion,
            "A native call under service '#{service}' has not returned after #{seconds} seconds. On macOS the KEK's " \
            "keychain item is asking for access in a dialog nobody has answered: click \"Always Allow\" (every new " \
            "ruby binary asks once). In a session with no UI the library reports KEK_ACCESS_DENIED (-18) instead."
    end
  end

  # Include in a native integration test: skips with the reason when no service is provisioned, and
  # makes the first call under it once per process with a timeout.
  module NativeIntegration
    def setup
      super
      @service, reason = NativeEnvironment.resolve
      skip(reason) unless @service
      NativeIntegration.warm_up(@service)
    end

    # Sessions a test run may hold at once: key files and native ephemeral keys some tests leave open.
    TEST_SESSIONS = 32

    # The Windows library locks 28 KiB of RAM per session, plus 4 KiB once, within the process's
    # minimum working set, which starts at about six sessions' worth and which the library never
    # raises; past it a session fails with MemoryProtectionFailed (-118). Before the first session,
    # raise the maximum and then the minimum working set for TEST_SESSIONS, keeping both limits soft,
    # as the Go integration tests and the Python port's NativeSessionMemory.reserve do. Elsewhere,
    # nothing: Linux and macOS bound locking by RLIMIT_MEMLOCK.
    def self.reserve_session_memory
      return unless HkdfGuard::Native::Interop::Platform.current == :windows

      system = HkdfGuard::Native::Interop::Windows::System.new
      pointer = Fiddle::TYPE_VOIDP
      size = Fiddle::TYPE_SIZE_T
      process = system.call("kernel32", "GetCurrentProcess", [], pointer)
      slots = Array.new(3) { Fiddle::Pointer.malloc(Fiddle::SIZEOF_SIZE_T, Fiddle::RUBY_FREE) }
      if system.call("kernel32", "GetProcessWorkingSetSizeEx", [pointer] * 4, Fiddle::TYPE_INT, process, *slots).zero?
        raise "GetProcessWorkingSetSizeEx failed (error #{Fiddle.win32_last_error})"
      end

      minimum, maximum = slots.first(2).map { _1[0, Fiddle::SIZEOF_SIZE_T].unpack1("J") }
      more = (4 + (28 * TEST_SESSIONS)) * 1024
      soft = 0x2 | 0x8 # QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE
      set = lambda do |min, max|
        system.call("kernel32", "SetProcessWorkingSetSizeEx", [pointer, size, size, -Fiddle::TYPE_INT],
                    Fiddle::TYPE_INT, process, min, max, soft)
      end
      # The maximum first: a minimum above the maximum is refused.
      return unless set.call(minimum, maximum + more).zero? || set.call(minimum + more, maximum + more).zero?

      raise "SetProcessWorkingSetSizeEx failed (error #{Fiddle.win32_last_error})"
    end

    def self.warm_up(service)
      @warm_up ||= begin
        reserve_session_memory
        NativeEnvironment.within_timeout(service) do
          HkdfGuard::Native::Interop::HkdfGuardNative.generate_and_wrap_dek(service).status
        end
      end
    end
  end
end

module HkdfGuardTest
  # The installed native library's hkdfguard command, and a private folder the library accepts key
  # files from: on macOS ~/.hkdfguard/ruby-tests (the per-user key file root when no policy is
  # installed), on Linux /var/lib/hkdfguard/keys/<user>-tests (made by the provisioning script), on
  # Windows %SystemDrive%\HkdfGuardKeys\<user>-tests (the default key file root's, made by
  # hkdfguard-dotnet's scripts/provision-windows-test-key.ps1; a KeyRootPaths policy isn't read). One
  # subfolder per run, removed at exit.
  module NativeHost
    TOOL_TIMEOUT = 60

    module_function

    def tool
      case HkdfGuard::Native::Interop::Platform.current
      when :mac_os
        library = NativeEnvironment.installed_mac_library
        library && File.join(File.dirname(library), "hkdfguard")
      when :linux then File.executable?("/usr/bin/hkdfguard") ? "/usr/bin/hkdfguard" : nil
      when :windows
        library = HkdfGuard::Native::Interop::Windows::System.new.installed_path
        File.join(File.dirname(library), "hkdfguard.exe").then { File.file?(_1) ? _1 : nil }
      end
    end

    # The folder for this run's key files, or nil (with key_directory_skip_reason) where there is none.
    # On Windows the provisioning script makes the folder itself: only an administrator can.
    def key_directory
      return @key_directory if defined?(@key_directory)

      root = key_root
      parent = HkdfGuard::Native::Interop::Platform.current == :windows ? root : root && File.dirname(root)
      @key_directory = parent && File.directory?(parent) ? make_run_directory(root) : nil
    end

    def key_directory_skip_reason
      "No folder the native library accepts key files from: on Linux, run sudo scripts/provision-linux-test-key.sh; " \
        "on Windows, hkdfguard-dotnet's scripts/provision-windows-test-key.ps1 as an administrator."
    end

    def key_root
      case HkdfGuard::Native::Interop::Platform.current
      when :mac_os then File.join(Dir.home, ".hkdfguard", "ruby-tests")
      when :linux then "/var/lib/hkdfguard/keys/#{Etc.getpwuid.name}-tests"
      # Environment.UserName, as the .NET tests and the provisioning script name the folder.
      when :windows then File.join("#{ENV.fetch('SystemDrive', 'C:')}/HkdfGuardKeys", "#{ENV.fetch('USERNAME')}-tests")
      end
    end

    def make_run_directory(root)
      FileUtils.mkdir_p(root, mode: 0o700)
      File.chmod(0o700, root)
      directory = File.join(root, "run-#{Process.pid}-#{SecureRandom.hex(4)}")
      Dir.mkdir(directory, 0o700)
      Minitest.after_run { FileUtils.rm_rf(directory) }
      directory
    end

    def new_path(extension = "key") = File.join(key_directory, "#{SecureRandom.hex(8)}.#{extension}")

    # A key file holding a DEK the library generates, written as hkdfguard wrap writes one.
    def new_key_file(service)
      result = HkdfGuard::Native::Interop::HkdfGuardNative.generate_and_wrap_dek(service)
      raise "generate_and_wrap_dek: #{result.status}" unless result.ok?

      path = new_path
      # Binary: on Windows a text-mode write turns each 0x0A of the wrapped key into CR LF.
      File.open(path, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600) { |file| file.write(result.output) }
      path
    end

    # Delivers a DEK into a new key file with hkdfguard wrap --dek-stdin, as a pipeline does; the
    # block writes the DEK's base64 to the command's standard input.
    def wrap(service, &)
      path = new_path
      run_tool("wrap", "--key-file-path", path, "--service-name", service, "--dek-stdin", &)
      path
    end

    def wrap_dek(service, dek) = wrap(service) { |stdin| stdin.write([dek].pack("m0")) }

    def run_tool(*arguments)
      command = tool or raise "The hkdfguard command was not found beside the installed native library."
      Open3.popen3(command, *arguments) do |stdin, stdout, stderr, thread|
        yield stdin
        stdin.close
        raise "hkdfguard #{arguments.first} timed out" unless thread.join(TOOL_TIMEOUT)
        unless thread.value.success?
          raise "hkdfguard #{arguments.first} exited #{thread.value.exitstatus}: #{stdout.read}#{stderr.read}"
        end
      end
    end
  end
end
