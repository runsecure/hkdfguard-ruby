# frozen_string_literal: true

require "fileutils"
require "etc"

module HkdfGuardTest
  # A folder for real files, owned by this account, under its home folder (never /tmp, which no
  # trusted path runs through), removed after the test. Include in a Minitest::Test.
  module TrustedFolder
    def setup
      super
      @working_directory = Dir.pwd
      # Windows has no passwd entry; its home folder admits only SYSTEM, Administrators and the account.
      home = Gem.win_platform? ? Dir.home : Etc.getpwuid(Process.euid).dir
      @dir = File.join(home, ".hkdfguard", "ruby-tests", "files-#{Process.pid}-#{rand(1 << 32).to_s(16)}")
      FileUtils.mkdir_p(@dir, mode: 0o700)
      File.chmod(0o700, File.dirname(@dir))
    end

    def teardown
      # Back to where the test started, should it have moved into the folder: Windows can't remove the
      # working directory.
      Dir.chdir(@working_directory)
      FileUtils.chmod_R("u+rwx", @dir) if File.exist?(@dir)
      FileUtils.rm_rf(@dir)
      super
    end

    # Writes contents to name in the folder (or below it), mode 0600, and returns its path.
    def write(name, contents, mode: 0o600)
      path = File.join(@dir, name)
      FileUtils.mkdir_p(File.dirname(path), mode: 0o700)
      File.binwrite(path, contents)
      File.chmod(mode, path)
      path
    end

    # Whether this is root on Linux or macOS, which owns and reads everything. (Windows reports an
    # euid of 0 for every account.)
    def root? = !Gem.win_platform? && Process.euid.zero?

    def allow_others_to_write(path) = TrustedFolder.allow_others_to_write(path)

    # Lets everyone write path: world-writable on Linux and macOS, an Allow entry for Everyone on
    # Windows (where a mode only sets the read-only attribute).
    def self.allow_others_to_write(path)
      return File.chmod(0o666, path) unless Gem.win_platform?

      output = IO.popen([system32("icacls.exe"), path.tr("/", "\\"), "/grant", "*S-1-1-0:(W)"],
                        err: %i[child out], &:read)
      raise "icacls failed: #{output}" unless Process.last_status.success?
    end

    # A Windows tool by its System32 path: a PATH with Git's or MSYS2's Unix tools first (as on CI's
    # Windows runners) finds their whoami instead, which knows no /user.
    def self.system32(tool) = File.join(ENV.fetch("SystemRoot", "C:/Windows"), "System32", tool)

    # Trusts this account, which owns the folder: by its user id, and on Windows by its SID.
    def me
      HkdfGuard::SecureFile::KeyFileTrust.new(windows_principals: TrustedFolder.windows_principals,
                                              unix_user_ids: [Process.euid])
    end

    # [this account's SID] on Windows, [] elsewhere.
    def self.windows_principals
      return [] unless Gem.win_platform?

      @windows_principals ||= begin
        output = IO.popen([system32("whoami.exe"), "/user", "/fo", "csv", "/nh"], err: %i[child out], &:read)
        sid = output[/S-1-[\d-]+/] or raise "whoami /user printed no SID: #{output.inspect}"
        [sid].freeze
      end
    end
  end
end
