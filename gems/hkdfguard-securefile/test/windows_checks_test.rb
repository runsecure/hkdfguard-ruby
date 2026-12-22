# frozen_string_literal: true

require_relative "test_helper"

class WindowsChecksTest < Minitest::Test
  include SecureFileTest

  SYSTEM = W::Loader::SYSTEM_SID
  ADMINS = W::Loader::ADMINISTRATORS_SID
  INSTALLER = W::Loader::TRUSTED_INSTALLER_SID
  USERS = "S-1-5-32-545"
  DEPLOYERS = "S-1-5-21-1111111111-2222222222-3333333333-1005"
  EVE = "S-1-5-21-1111111111-2222222222-3333333333-1001"
  PATH = "C:\\HkdfGuardKeys\\myapp\\v1.key"
  ACCOUNTS = { EVE => "CONTOSO\\eve", USERS => "BUILTIN\\Users" }.freeze

  def checks = SF::WindowsChecks.new(ACCOUNTS.method(:[]))
  def allow(sid, mask, inherit_only: false) = W::Ace.new(type: :allow, inherit_only: inherit_only, sid: sid, mask: mask)
  def security(owner, *aces) = W::Security.new(owner: owner, aces: aces)
  def trusted = checks.trusted_principals(SF::KeyFileTrust::ADMINISTRATORS_ONLY)

  def untrusted(why, path = PATH, &)
    error = assert_raises(HkdfGuard::UnauthorizedAccessError, &)
    assert_equal "'#{path}' is not trusted: #{why}. Keep it in a folder of its own that only administrators (or a " \
                 "trusted deployer, see KeyFileTrust) can modify, with inherited permissions removed.", error.message
  end

  def test_trusted_principals
    assert_equal [SYSTEM, ADMINS, INSTALLER], trusted
    trust = SF::KeyFileTrust.new(windows_principals: [DEPLOYERS, "s-1-5-021-1-2-3-1006"])

    assert_equal [SYSTEM, ADMINS, INSTALLER, DEPLOYERS, "S-1-5-21-1-2-3-1006"], checks.trusted_principals(trust)
  end

  def test_trusted_principals_refuse_groups_everyone_is_in
    never = SF::WindowsChecks::NEVER_TRUSTED + %w[S-1-5-21-1111111111-2222222222-3333333333-513
                                                  S-1-5-21-1111111111-2222222222-3333333333-514
                                                  S-1-5-21-4444444444-5555555555-6666666666-515]
    never.each do |sid|
      error = assert_raises(ArgumentError) do
        checks.trusted_principals(SF::KeyFileTrust.new(windows_principals: [sid]))
      end
      assert_match(/\AKeyFileTrust#windows_principals holds .*#{Regexp.escape(sid)}.*, a group every account/,
                   error.message)
    end
    error = assert_raises(ArgumentError) { checks.trusted_principals(SF::KeyFileTrust.new(windows_principals: [USERS])) }

    assert_match(/holds BUILTIN\\Users \(S-1-5-32-545\), a group/, error.message)
  end

  def test_trusted_principals_accept_narrower_groups
    %w[S-1-5-21-1111111111-2222222222-3333333333-512 S-1-5-21-1111111111-2222222222-3333333333-1513
       S-1-5-21-1111111111-2222222222-3333333333 S-1-5-80-1111111111-2222222222-3333333333-4444444444-513].each do |sid|
      assert_includes checks.trusted_principals(SF::KeyFileTrust.new(windows_principals: [sid])), sid
    end
  end

  def test_trusted_principals_refuse_something_that_is_not_a_sid
    error = assert_raises(ArgumentError) do
      checks.trusted_principals(SF::KeyFileTrust.new(windows_principals: ["deployers"]))
    end
    assert_equal "KeyFileTrust#windows_principals holds 'deployers', which is not a security identifier (S-1-...).",
                 error.message
  end

  def test_path_form
    checks.verify_path_form(PATH, "Fixed")
    ["\\\\server\\share\\v1.key", "\\\\?\\C:\\HkdfGuardKeys\\v1.key", "\\\\.\\PhysicalDrive0",
     "//server/share/v1.key"].each do |path|
      untrusted("it is a UNC or device path; trusted files are only read from a local drive", path) do
        checks.verify_path_form(path, "Fixed")
      end
    end
    %w[Network Removable CDRom Ram NoRootDirectory Unknown].each do |type|
      untrusted("it is on a #{type} drive; trusted files are only read from a local fixed drive") do
        checks.verify_path_form(PATH, type)
      end
    end
  end

  def test_final_path
    checks.verify_final_path(PATH, "\\\\?\\#{PATH}")
    checks.verify_final_path(PATH, "\\\\?\\c:\\hkdfguardkeys\\MYAPP\\v1.KEY")
    ["\\\\?\\D:\\elsewhere\\v1.key", "\\\\?\\C:\\real\\HkdfGuardKeys\\myapp\\v1.key",
     "\\\\?\\UNC\\server\\share\\myapp\\v1.key", PATH].each do |final|
      untrusted("it opens '#{final}' - its path runs through a symbolic link, junction, mount point or substituted " \
                "drive. Configure it as the full, real path") { checks.verify_final_path(PATH, final) }
    end
  end

  def test_short_name_requested_is_refused
    untrusted("it opens '\\\\?\\C:\\Program Files\\x.key' - its path runs through a symbolic link, junction, mount " \
              "point or substituted drive. Configure it as the full, real path", "C:\\PROGRA~1\\x.key") do
      checks.verify_final_path("C:\\PROGRA~1\\x.key", "\\\\?\\C:\\Program Files\\x.key")
    end
  end

  def test_reparse_point
    checks.verify_not_reparse_point(false, PATH, "C:\\HkdfGuardKeys")
    untrusted("'C:\\HkdfGuardKeys' is a symbolic link, junction or other reparse point") do
      checks.verify_not_reparse_point(true, PATH, "C:\\HkdfGuardKeys")
    end
  end

  def test_trusted_owner_and_read_only_for_everyone_else
    checks.verify_trusted_only(security(ADMINS, allow(SYSTEM, 0x1F01FF), allow(USERS, 0x1200A9)), PATH, PATH,
                               SF::WindowsChecks::GUARDED_RIGHTS, trusted)
  end

  def test_untrusted_or_missing_owner
    untrusted("'#{PATH}' is owned by CONTOSO\\eve (#{EVE}), not SYSTEM, Administrators, TrustedInstaller or a " \
              "trusted deployer") do
      checks.verify_trusted_only(security(EVE), PATH, PATH, SF::WindowsChecks::GUARDED_RIGHTS, trusted)
    end
    untrusted("'#{PATH}' is owned by an unknown principal, not SYSTEM, Administrators, TrustedInstaller or a " \
              "trusted deployer") do
      checks.verify_trusted_only(security(nil), PATH, PATH, SF::WindowsChecks::GUARDED_RIGHTS, trusted)
    end
  end

  def test_any_write_right_for_an_untrusted_principal_is_refused
    { 0x2 => "WriteData", 0x4 => "AppendData", 0x10 => "WriteExtendedAttributes",
      0x40 => "DeleteSubdirectoriesAndFiles", 0x10000 => "Delete", 0x40000 => "ChangePermissions",
      0x80000 => "TakeOwnership", 0x10000000 => "GenericAll", 0x40000000 => "GenericWrite" }.each do |mask, name|
      untrusted("'C:\\HkdfGuardKeys' grants #{name} to CONTOSO\\eve (#{EVE})") do
        checks.verify_trusted_only(security(ADMINS, allow(EVE, mask)), PATH, "C:\\HkdfGuardKeys",
                                   SF::WindowsChecks::GUARDED_RIGHTS, trusted)
      end
    end
  end

  def test_a_trusted_deployer_may_own_and_modify
    with_deployers = checks.trusted_principals(SF::KeyFileTrust.new(windows_principals: [DEPLOYERS]))
    checks.verify_trusted_only(security(DEPLOYERS, allow(DEPLOYERS, 0x1F01FF)), PATH, PATH,
                               SF::WindowsChecks::GUARDED_RIGHTS, with_deployers)
  end

  def test_deny_and_inherit_only_entries_are_ignored_and_unknown_ones_refused
    deny = W::Ace.new(type: :deny, inherit_only: false, sid: EVE, mask: 0x1F01FF)
    checks.verify_trusted_only(security(ADMINS, deny, allow(EVE, 0x1F01FF, inherit_only: true)), PATH, PATH,
                               SF::WindowsChecks::GUARDED_RIGHTS, trusted)
    unknown = W::Ace.new(type: :unknown, inherit_only: false, sid: nil, mask: 0)
    untrusted("'#{PATH}' has an access control entry this check can't read") do
      checks.verify_trusted_only(security(ADMINS, unknown), PATH, PATH, SF::WindowsChecks::GUARDED_RIGHTS, trusted)
    end
  end

  def test_drive_root_allows_creating_folders_but_not_renaming_them
    root = security(SYSTEM, allow("S-1-5-11", 0x6 | 0x100000))
    checks.verify_trusted_only(root, PATH, "C:\\", SF::WindowsChecks::GUARDED_ROOT_RIGHTS, trusted)
    untrusted("'C:\\' grants DeleteSubdirectoriesAndFiles to S-1-5-11") do
      checks.verify_trusted_only(security(SYSTEM, allow("S-1-5-11", 0x40)), PATH, "C:\\",
                                 SF::WindowsChecks::GUARDED_ROOT_RIGHTS, trusted)
    end
  end
end
