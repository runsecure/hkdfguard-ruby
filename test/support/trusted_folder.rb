# frozen_string_literal: true

require "fileutils"
require "etc"

module HkdfGuardTest
  # A folder for real files, owned by this account, under its home folder (never /tmp, which no
  # trusted path runs through), removed after the test. Include in a Minitest::Test.
  module TrustedFolder
    def setup
      super
      home = Etc.getpwuid(Process.euid).dir
      @dir = File.join(home, ".hkdfguard", "ruby-tests", "files-#{Process.pid}-#{rand(1 << 32).to_s(16)}")
      FileUtils.mkdir_p(@dir, mode: 0o700)
      File.chmod(0o700, File.dirname(@dir))
    end

    def teardown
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

    # Trusts this account, which owns the folder.
    def me = HkdfGuard::SecureFile::KeyFileTrust.new(unix_user_ids: [Process.euid])
  end
end
