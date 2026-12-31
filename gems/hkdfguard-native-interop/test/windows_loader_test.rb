# frozen_string_literal: true

require_relative "test_helper"

# The Windows loader's policy, against a fake system: every check, on every platform. The Fiddle
# bindings under it (Windows::System) run only on Windows.
class WindowsLoaderTest < Minitest::Test
  include InteropTest

  W = I::Windows
  L = W::Loader
  PATH = "C:\\Program Files\\HkdfGuard\\v1\\HkdfGuard.dll"
  SYSTEM = L::SYSTEM_SID
  ADMINS = L::ADMINISTRATORS_SID
  INSTALLER = L::TRUSTED_INSTALLER_SID
  USERS = "S-1-5-32-545"
  EVE = "S-1-5-21-1-2-3-1001"
  FULL = 0x1F01FF
  READ_EXECUTE = 0x1200A9

  def self.allow(sid, mask, inherit_only: false)
    W::Ace.new(type: :allow, inherit_only: inherit_only, sid: sid,
               mask: mask)
  end

  def self.deny(sid, mask) = W::Ace.new(type: :deny, inherit_only: false, sid: sid, mask: mask)

  PROGRAM_FILES_ACES = [allow(INSTALLER, FULL), allow(SYSTEM, FULL), allow(ADMINS, FULL),
                        allow(USERS, READ_EXECUTE)].freeze
  SECURITY = {
    "C:\\" => W::Security.new(owner: SYSTEM, aces: [allow(ADMINS, FULL), allow(SYSTEM, FULL),
                                                    allow(USERS, READ_EXECUTE),
                                                    # Users may create folders in C:\, but not rename them.
                                                    allow("S-1-5-11", 0x4 | 0x2 | 0x100000)]),
    "C:\\Program Files" => W::Security.new(owner: INSTALLER, aces: PROGRAM_FILES_ACES),
    "C:\\Program Files\\HkdfGuard" => W::Security.new(owner: ADMINS, aces: PROGRAM_FILES_ACES),
    "C:\\Program Files\\HkdfGuard\\v1" => W::Security.new(owner: ADMINS, aces: PROGRAM_FILES_ACES),
    PATH => W::Security.new(owner: ADMINS, aces: PROGRAM_FILES_ACES)
  }.freeze

  SIGNER = W::VerifiedSigner.new(leaf_subject: L::EXPECTED_PUBLISHER,
                                 leaf_eku_oids: [L::CODE_SIGNING_EKU, L::EXPECTED_PROFILE_EKU],
                                 root_sha256: L::EXPECTED_ROOT_SHA256.downcase)

  # A PE file's first bytes: DOS header, then the COFF header at 0x80.
  def self.pe(machine: 0x8664, characteristics: 0x2022, at: 0x80)
    dos = "MZ".b.ljust(0x3C, "\0") + [at].pack("V")
    dos.ljust(at, "\0") + "PE\0\0".b + [machine, 6, 0, 0, 0, 0xF0, characteristics].pack("vvVVVvv")
  end

  class FakeSystem
    attr_accessor :installed_path, :security_of, :reparse, :signature, :head, :architecture, :version,
                  :revocation, :loaded_as, :accounts
    attr_reader :closed, :loaded, :revocation_checked

    def initialize
      @installed_path = PATH
      @security_of = SECURITY.dup
      @reparse = []
      @signature = [0, SIGNER]
      @head = WindowsLoaderTest.pe
      @architecture = "x86_64"
      @version = "0.9.4"
      @revocation = 0
      @loaded_as = PATH
      @accounts = { ADMINS => "BUILTIN\\Administrators", EVE => "CONTOSO\\eve" }
      @closed = []
    end

    def file?(path) = @security_of.key?(path)
    def security(path) = @security_of.fetch(path)
    def reparse_point?(path) = @reparse.include?(path)
    def verify_embedded_signature(_path) = @signature
    def read_head(_path, limit) = @head.byteslice(0, limit)
    def file_version(_path) = @version
    def account_name(sid) = @accounts[sid]

    def check_revocation(_path)
      @revocation_checked = true
      @revocation
    end

    def load_library(path)
      @loaded = path
      :handle
    end

    def module_file_name(handle)
      raise "unexpected handle" unless handle == :handle

      @loaded_as
    end

    def close_library(handle) = @closed << handle
  end

  def setup
    @system = FakeSystem.new
  end

  def loader = L.new(@system)

  def refused(message = nil, &)
    error = assert_raises(HkdfGuard::SecurityCheckError, &)
    message.is_a?(Regexp) ? assert_match(message, error.message) : (assert_equal message, error.message if message)
    error
  end

  # Load

  def test_loads_the_verified_library
    library = loader.load

    assert_equal I::LoadedLibrary.new(handle: :handle, path: PATH, version: "0.9.4"), library
    assert_equal PATH, @system.loaded
    assert @system.revocation_checked
    assert_empty @system.closed
  end

  def test_not_installed
    @system.security_of.delete(PATH)
    error = assert_raises(I::NativeLibraryNotFoundError) { loader.load }

    assert_equal "The HkdfGuard native KMS library is not installed at '#{PATH}'. Install it there; it is never " \
                 "loaded from anywhere else.", error.message
  end

  def test_each_check_runs_before_the_file_is_mapped
    checks = {
      -> { @system.reparse << "C:\\Program Files\\HkdfGuard" } => /is a symbolic link or junction/,
      -> { @system.signature = [-2_146_762_496, nil] } => /\(WinVerifyTrust status 0x800B0100\)\.\z/,
      -> { @system.head = "not a PE file" } => /Could not read the PE header/,
      -> { @system.version = "0.9.3" } => /is HkdfGuard native library version 0.9.3/,
      -> { @system.revocation = W::RevocationPolicy::CRYPT_REVOKED } => /has been revoked/,
      -> { @system.revocation = -2_146_762_479 } => /explicitly distrusts/ # TRUST_E_EXPLICIT_DISTRUST
    }
    checks.each do |arrange, message|
      setup
      arrange.call
      refused(message) { loader.load }

      assert_nil @system.loaded
    end
  end

  def test_unreachable_revocation_servers_still_load
    @system.revocation = -2_146_885_613 # CRYPT_E_REVOCATION_OFFLINE

    assert_equal PATH, loader.load.path
  end

  def test_refuses_and_unloads_a_module_loaded_from_elsewhere
    @system.loaded_as = "C:\\Users\\eve\\HkdfGuard.dll"
    refused("'#{PATH}' passed verification, but Windows loaded 'C:\\Users\\eve\\HkdfGuard.dll' instead (a module " \
            "of the same name was already loaded, or the load was redirected); refusing to use it.") { loader.load }

    assert_equal [:handle], @system.closed
  end

  def test_loaded_module_is_compared_ignoring_case_and_long_path_prefix
    @system.loaded_as = "\\\\?\\c:\\program files\\hkdfguard\\V1\\hkdfguard.DLL"

    assert_equal PATH, loader.load.path
    loader.verify_loaded_module("\\\\?\\UNC\\srv\\share\\x.dll", "\\\\srv\\share\\X.dll")
  end

  # Location

  def test_reparse_point_message
    @system.reparse << PATH
    refused("'#{PATH}' is a symbolic link or junction; the HkdfGuard native library is only loaded through a real " \
            "path.") { loader.verify_location(PATH) }
  end

  def test_the_drive_root_is_not_checked_for_reparse_points
    @system.reparse << "C:\\"

    loader.verify_location(PATH)
  end

  def test_verify_location_strips_a_long_path_prefix
    loader.verify_location("\\\\?\\#{PATH}")
  end

  def test_untrusted_owner
    @system.security_of["C:\\Program Files\\HkdfGuard"] = W::Security.new(owner: EVE, aces: PROGRAM_FILES_ACES)
    refused("'C:\\Program Files\\HkdfGuard' is owned by CONTOSO\\eve (#{EVE}); the HkdfGuard native library is " \
            "only loaded from a location owned by SYSTEM, Administrators, or TrustedInstaller.") do
      loader.verify_location(PATH)
    end
  end

  def test_owner_without_an_account_name_or_without_an_owner
    @system.security_of[PATH] = W::Security.new(owner: "S-1-5-21-9", aces: [])
    refused(/\A'#{Regexp.escape(PATH)}' is owned by S-1-5-21-9;/) { loader.verify_location(PATH) }
    @system.security_of[PATH] = W::Security.new(owner: nil, aces: [])
    refused(/is owned by an unknown principal;/) { loader.verify_location(PATH) }
  end

  def test_write_grant_to_an_untrusted_principal
    aces = PROGRAM_FILES_ACES + [self.class.allow(EVE, 0x2 | 0x100000)]
    @system.security_of["C:\\Program Files\\HkdfGuard\\v1"] = W::Security.new(owner: ADMINS, aces: aces)
    refused("'C:\\Program Files\\HkdfGuard\\v1' grants WriteData, Synchronize to CONTOSO\\eve (#{EVE}); the " \
            "HkdfGuard native library is only loaded from a location that only SYSTEM, Administrators, or " \
            "TrustedInstaller can modify.") { loader.verify_location(PATH) }
  end

  def test_inherit_only_and_deny_entries_do_not_apply
    aces = PROGRAM_FILES_ACES + [self.class.allow(EVE, FULL, inherit_only: true), self.class.deny(EVE, FULL)]
    @system.security_of[PATH] = W::Security.new(owner: ADMINS, aces: aces)

    loader.verify_location(PATH)
  end

  def test_an_unreadable_entry_is_refused
    aces = [W::Ace.new(type: :unknown, inherit_only: false, sid: nil, mask: 0)]
    @system.security_of[PATH] = W::Security.new(owner: ADMINS, aces: aces)
    refused("'#{PATH}' has an access control entry this loader can't read; the HkdfGuard native library is only " \
            "loaded from a location whose access it can check.") { loader.verify_location(PATH) }
  end

  def test_the_drive_root_is_held_only_to_renaming_rights
    root = SECURITY.fetch("C:\\")
    @system.security_of["C:\\"] = W::Security.new(owner: SYSTEM, aces: root.aces + [self.class.allow(EVE, 0x2)])

    loader.verify_location(PATH)
    @system.security_of["C:\\"] = W::Security.new(owner: SYSTEM, aces: root.aces + [self.class.allow(EVE, 0x40)])
    refused(/\A'C:\\' grants DeleteSubdirectoriesAndFiles to CONTOSO\\eve/) { loader.verify_location(PATH) }
    @system.security_of["C:\\"] = W::Security.new(owner: EVE, aces: root.aces)
    refused(/\A'C:\\' is owned by CONTOSO\\eve/) { loader.verify_location(PATH) }
  end

  def test_a_writable_entry_for_a_trusted_principal_is_allowed
    aces = [self.class.allow(SYSTEM, FULL), self.class.allow(INSTALLER, 0x10000000)]
    @system.security_of[PATH] = W::Security.new(owner: INSTALLER, aces: aces)

    loader.verify_location(PATH)
  end

  # Signature

  def test_signature_status_is_shown_as_an_unsigned_hresult
    @system.signature = [-2_146_762_496, nil]
    refused("'#{PATH}' does not carry a valid, trusted Authenticode signature (WinVerifyTrust status " \
            "0x800B0100).") { loader.verify_signature(PATH, L::EXPECTED_PUBLISHER) }
  end

  def test_signer_identity
    expected = L::EXPECTED_PUBLISHER
    loader.verify_signer_identity(PATH, SIGNER, expected)
    refused("'#{PATH}' is signed by 'CN=Eve', not the expected HkdfGuard publisher '#{expected}'.") do
      loader.verify_signer_identity(PATH, SIGNER.with(leaf_subject: "CN=Eve"), expected)
    end
    refused("'#{PATH}' is signed under a root with SHA-256 00, not Microsoft Identity Verification Root " \
            "Certificate Authority 2020 (#{L::EXPECTED_ROOT_SHA256}), which HkdfGuard is signed under.") do
      loader.verify_signer_identity(PATH, SIGNER.with(root_sha256: "00"), expected)
    end
    refused("'#{PATH}' is signed with a certificate not issued for code signing (no EKU 1.3.6.1.5.5.7.3.3).") do
      loader.verify_signer_identity(PATH, SIGNER.with(leaf_eku_oids: [L::EXPECTED_PROFILE_EKU]), expected)
    end
    refused("'#{PATH}' is signed with a certificate not issued under HkdfGuard's Artifact Signing profile (no EKU " \
            "#{L::EXPECTED_PROFILE_EKU}).") do
      loader.verify_signer_identity(PATH, SIGNER.with(leaf_eku_oids: [L::CODE_SIGNING_EKU]), expected)
    end
  end

  # Image kind

  def test_pe_header
    assert_equal [0x2022, 0x8664], L.read_pe_header(self.class.pe)
    assert_nil L.read_pe_header(nil)
    assert_nil L.read_pe_header("MZ".b)
    assert_nil L.read_pe_header("ZM".b.ljust(0x100, "\0"))
    assert_nil L.read_pe_header(self.class.pe.byteslice(0, 0x90))
    assert_nil L.read_pe_header(self.class.pe.sub("PE\0\0".b, "NE\0\0".b))
  end

  def test_image_kind
    loader.verify_image_kind(PATH, self.class.pe(machine: 0xAA64), "aarch64")
    loader.verify_image_kind(PATH, self.class.pe(machine: 0x14C), "i686")
    refused("Could not read the PE header of '#{PATH}'; refusing to load it.") do
      loader.verify_image_kind(PATH, "", "x86_64")
    end
    refused("'#{PATH}' is signed by the HkdfGuard publisher but is not a DLL (an executable renamed into place?); " \
            "refusing to load it.") { loader.verify_image_kind(PATH, self.class.pe(characteristics: 0x22), "x64") }
    refused("'#{PATH}' is built for Arm64, but this is a X64 process; refusing to load it.") do
      loader.verify_image_kind(PATH, self.class.pe(machine: 0xAA64), "x64")
    end
    refused("'#{PATH}' is built for 0x01C4, but this is a riscv64 process; refusing to load it.") do
      loader.verify_image_kind(PATH, self.class.pe(machine: 0x1C4), "riscv64")
    end
  end

  # Version

  def test_minimum_version
    loader.verify_minimum_version(PATH, "0.9.4")
    loader.verify_minimum_version(PATH, "1.0.0")
    refused("'#{PATH}' carries no readable version resource, so it predates 0.9.4, the oldest HkdfGuard native " \
            "library this package accepts; install a current release.") { loader.verify_minimum_version(PATH, nil) }
    refused("'#{PATH}' is HkdfGuard native library version 0.9.3, older than the minimum this package accepts " \
            "(0.9.4); install a current release.") { loader.verify_minimum_version(PATH, "0.9.3") }
  end

  # Helpers

  def test_parent_of
    assert_equal "C:\\Program Files\\HkdfGuard", L.parent_of("C:\\Program Files\\HkdfGuard\\v1\\")
    assert_equal "C:\\", L.parent_of("C:\\Program Files")
    assert_equal "C:\\", L.parent_of("C:/Program Files")
    assert_nil L.parent_of("C:\\")
    assert_nil L.parent_of("C:")
    assert_nil L.parent_of("")
    assert_nil L.parent_of("relative")
  end

  def test_strip_long_path_prefix
    assert_equal "C:\\x", L.strip_long_path_prefix("\\\\?\\C:\\x")
    assert_equal "\\\\srv\\share", L.strip_long_path_prefix("\\\\?\\unc\\srv\\share")
    assert_equal "C:\\x", L.strip_long_path_prefix("C:\\x")
  end

  def test_describe_rights
    assert_equal "0", L.describe_rights(0)
    assert_equal "ReadData, GenericAll", L.describe_rights(0x10000001)
    assert_equal "WriteData, 0x200", L.describe_rights(0x202)
  end

  def test_dotnet_subject
    entries = [["C", "US", 19], ["ST", "co", 12], ["L", "Littleton", 12], ["O", "Torin Blair", 12],
               ["CN", "Torin Blair", 12]]

    assert_equal L::EXPECTED_PUBLISHER, L.dotnet_subject(entries)
    assert_equal "E=a@b, CN=x", L.dotnet_subject([%w[CN x], ["emailAddress", "a@b"]])
  end

  def test_revocation_policy
    assert W::RevocationPolicy.refuses?(W::RevocationPolicy::CERTIFICATE_REVOKED)
    assert_equal 0x800B0111, W::RevocationPolicy::EXPLICIT_DISTRUST & 0xFFFFFFFF
    assert W::RevocationPolicy.refuses?(W::RevocationPolicy::EXPLICIT_DISTRUST)
    refute W::RevocationPolicy.refuses?(0)
    W::RevocationPolicy.verify(PATH, 0)
    refused("'#{PATH}' is signed with a certificate that has been revoked; refusing to load it. Install a current " \
            "release.") { W::RevocationPolicy.verify(PATH, W::RevocationPolicy::CERTIFICATE_REVOKED) }
    refused("'#{PATH}' is signed with a certificate this machine explicitly distrusts (it is in an Untrusted " \
            "Certificates store); refusing to load it.") do
      W::RevocationPolicy.verify(PATH, W::RevocationPolicy::EXPLICIT_DISTRUST)
    end
  end

  def test_rights_constants
    assert_equal 0x500D0056, L::GUARDED_RIGHTS
    assert_equal 0x100C0040, L::GUARDED_ROOT_RIGHTS
  end
end
