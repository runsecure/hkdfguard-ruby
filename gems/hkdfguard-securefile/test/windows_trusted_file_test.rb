# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

# TrustedFile's Windows wiring, against a fake WindowsSystem: the order of the checks, what is
# checked through the handle and what by path, and that a refused file is closed.
class WindowsTrustedFileTest < Minitest::Test
  include SecureFileTest

  ADMINS = W::Loader::ADMINISTRATORS_SID
  SYSTEM = W::Loader::SYSTEM_SID
  EVE = "S-1-5-21-1-2-3-1001"
  PATH = "C:\\HkdfGuardKeys\\myapp\\secrets.json"
  FOLDERS = ["C:\\HkdfGuardKeys\\myapp", "C:\\HkdfGuardKeys"].freeze

  class FakeFile < StringIO
    attr_reader :closed_count

    def close
      @closed_count = (@closed_count || 0) + 1
      super
    end
  end

  class FakeSystem
    attr_accessor :drive, :final, :securities, :reparse, :opened, :calls

    def initialize
      @drive = "Fixed"
      @final = "\\\\?\\#{PATH}"
      admin_only = SecureFileTest::W::Security.new(owner: ADMINS, aces: [])
      @securities = (FOLDERS + ["C:\\", :file]).to_h { [_1, admin_only] }
      @reparse = []
      @calls = []
    end

    def account_name(sid) = sid == EVE ? "CONTOSO\\eve" : nil
    def full_path(path) = path.sub(/\A\.\\/, "C:\\HkdfGuardKeys\\myapp\\")
    def drive_type(_path) = @drive

    def open(path)
      @calls << [:open, path]
      @opened = FakeFile.new("{\"a\":1}".b)
    end

    def final_path(_file) = @final
    def file_security(file, _path) = file.equal?(@opened) ? @securities.fetch(:file) : raise("not through the handle")

    def security(path)
      @calls << [:security, path]
      @securities.fetch(path)
    end

    def reparse_point?(path) = @reparse.include?(path)
  end

  def setup
    @system = FakeSystem.new
  end

  def open_file(path = PATH, trust = SF::KeyFileTrust::ADMINISTRATORS_ONLY)
    SF::TrustedFile.open_windows(path, trust, @system)
  end

  def test_opens_a_trusted_file_and_checks_every_folder_up_to_the_root
    file = open_file

    assert_equal "{\"a\":1}", file.read
    assert_equal [[:open, PATH], [:security, FOLDERS[0]], [:security, FOLDERS[1]], [:security, "C:\\"]], @system.calls
  end

  def test_a_relative_path_is_made_full_first
    @system.final = "\\\\?\\C:\\HkdfGuardKeys\\myapp\\x.json"
    open_file(".\\x.json")

    assert_equal [:open, "C:\\HkdfGuardKeys\\myapp\\x.json"], @system.calls.first
  end

  def test_refuses_before_opening_a_unc_path_or_another_drive
    assert_raises(HkdfGuard::UnauthorizedAccessError) { open_file("\\\\server\\share\\s.json") }
    @system.drive = "Network"
    assert_raises(HkdfGuard::UnauthorizedAccessError) { open_file }
    assert_empty @system.calls
  end

  def test_refuses_an_untrusted_principal_before_opening
    error = assert_raises(ArgumentError) { open_file(PATH, SF::KeyFileTrust.new(windows_principals: ["S-1-1-0"])) }

    assert_match(/S-1-1-0/, error.message)
    assert_empty @system.calls
  end

  def test_each_check_after_opening_closes_the_file
    [-> { @system.final = "\\\\?\\D:\\elsewhere\\secrets.json" },
     -> { @system.securities[:file] = W::Security.new(owner: EVE, aces: []) },
     -> { @system.reparse << FOLDERS[1] },
     -> { @system.securities[FOLDERS[0]] = W::Security.new(owner: EVE, aces: []) },
     -> { @system.securities["C:\\"] = W::Security.new(owner: EVE, aces: []) }].each do |arrange|
      setup
      arrange.call
      assert_raises(HkdfGuard::UnauthorizedAccessError) { open_file }
      assert_equal 1, @system.opened.closed_count
    end
  end

  def test_the_drive_root_is_held_only_to_renaming_rights
    creator = W::Ace.new(type: :allow, inherit_only: false, sid: "S-1-5-11", mask: 0x6)
    @system.securities["C:\\"] = W::Security.new(owner: SYSTEM, aces: [creator])

    refute_nil open_file
    @system.securities[FOLDERS[1]] = W::Security.new(owner: ADMINS, aces: [creator])
    assert_raises(HkdfGuard::UnauthorizedAccessError) { open_file }
  end

  def test_a_trusted_deployer
    @system.securities[:file] = W::Security.new(owner: EVE, aces: [])

    refute_nil open_file(PATH, SF::KeyFileTrust.new(windows_principals: [EVE]))
  end
end
