# frozen_string_literal: true

require_relative "test_helper"

class MacOsLoaderTest < Minitest::Test
  include InteropTest

  L = I::MacOs::Loader
  ROOT = 0
  USER = 501
  WHEEL = 0
  ADMIN = 80
  STAFF = 20
  HOME = "/Users/test"
  USER_PATH = L.user_path(HOME)
  SYSTEM_OWNERS = [0].freeze
  USER_OWNERS = [0, USER].freeze

  def self.dir(owner, group, mode)
    I::FileStatus.new(owner_id: owner, group_id: group, permissions: mode, type: :directory)
  end

  def self.file(owner, group, mode)
    I::FileStatus.new(owner_id: owner, group_id: group, permissions: mode, type: :regular_file)
  end

  SYSTEM_INSTALL = {
    "/" => dir(ROOT, ADMIN, 0o1775),
    "/Library" => dir(ROOT, WHEEL, 0o755),
    "/Library/Application Support" => dir(ROOT, ADMIN, 0o755),
    "/Library/Application Support/HkdfGuard" => dir(ROOT, WHEEL, 0o755),
    L::SYSTEM_DIRECTORY => dir(ROOT, WHEEL, 0o755),
    L::SYSTEM_PATH => file(ROOT, WHEEL, 0o644)
  }.freeze

  USER_INSTALL = {
    "/" => dir(ROOT, ADMIN, 0o1775),
    "/Users" => dir(ROOT, ADMIN, 0o755),
    HOME => dir(USER, STAFF, 0o750),
    "#{HOME}/.hkdfguard" => dir(USER, STAFF, 0o700),
    "#{HOME}/.hkdfguard/v1" => dir(USER, STAFF, 0o700),
    USER_PATH => file(USER, STAFF, 0o644)
  }.freeze

  # A Mach-O header and load commands: an arm64 dylib at version, loading dependencies.
  def self.mach_o(version: 0x0000_0904, dependencies: ["/usr/lib/libSystem.B.dylib"], magic: L::MACH_MAGIC_64,
                  cpu: L::CPU_TYPE_ARM64, extra: [])
    commands = [dylib_command(L::LC_ID_DYLIB, "@rpath/libhkdfguard.dylib", version)]
    commands += dependencies.map { |name| dylib_command(0xC, name, 0x10000) }
    commands += extra
    body = commands.join
    [magic, cpu, 0, 6, commands.size, body.bytesize, 0, 0].pack("V8") + body
  end

  def self.dylib_command(id, name, version)
    name_bytes = "#{name}\0".b
    size = (24 + name_bytes.bytesize + 7) / 8 * 8
    [id, size, 24, 2, version, 0x10000].pack("V6") + name_bytes.ljust(size - 24, "\0")
  end

  # The OS as the loader sees it: a standard system install unless a test changes it.
  class FakeSystem
    attr_accessor :architecture, :darwin_major, :environment, :initial_environment, :euid,
                  :home_directory, :probes, :statuses, :signatures, :revocation, :head, :loaded_image,
                  :identity_changes, :identity_error
    attr_reader :closed, :opened, :identity_calls

    def initialize
      @architecture = "arm64"
      @darwin_major = 27
      @environment = {}
      @initial_environment = "HOME=#{HOME}\0PATH=/usr/bin:/bin\0"
      @euid = USER
      @home_directory = HOME
      @probes = { L::SYSTEM_PATH => 0 }
      @statuses = SYSTEM_INSTALL.dup
      @signatures = [0, 0]
      @revocation = 0
      @head = MacOsLoaderTest.mach_o
      @loaded_image = :expected
      @identity_changes = {}
      @identity_calls = Hash.new(0)
      @closed = []
      @opened = []
    end

    def env(name) = @environment[name]
    def probe(path) = @probes.fetch(path, L::ENOENT)
    def status(path) = @statuses.fetch(path)
    def read_head(_path, limit) = @head.byteslice(0, limit)
    def check_code_signature(_path, requirement) = requirement == L::CODE_REQUIREMENT && @signatures.shift
    def check_code_signature_revocation(_path, _requirement) = @revocation

    # The n-th look at path (1-based) sees identity_changes[[path, n]] when there is one.
    def identity(path)
      raise @identity_error if @identity_error

      call = @identity_calls[path] += 1
      @identity_changes.fetch([path, call]) { "identity of #{path}" }
    end

    def open_library(path)
      @opened << path
      :handle
    end

    def image_path(handle, export)
      raise "wrong handle" unless handle == :handle && export == L::PROBE_EXPORT

      @loaded_image == :expected ? @opened.last : @loaded_image
    end

    def close_library(handle) = @closed << handle
  end

  def setup
    @system = FakeSystem.new
  end

  def loader = L.new(@system)
  def load = loader.load

  def refused(message = nil, &)
    error = assert_raises(HkdfGuard::SecurityCheckError, &)
    message.is_a?(Regexp) ? assert_match(message, error.message) : (assert_equal message, error.message if message)
    error
  end

  def verify(statuses, path, owners) = loader.verify_location(path, statuses.method(:fetch), owners)

  # Load

  def test_a_standard_system_install_loads
    library = load

    assert_equal L::SYSTEM_PATH, library.path
    assert_equal "0.9.4", library.version
    assert_equal :handle, library.handle
    assert_empty @system.closed
    assert_equal 3, @system.identity_calls[L::SYSTEM_PATH], "snapshotted before verifying, before and after loading"
    assert_empty @system.signatures, "signature checked before and after loading"
  end

  def test_a_standard_user_install_loads
    @system.probes = { USER_PATH => 0 }
    @system.statuses = USER_INSTALL.dup

    assert_equal USER_PATH, L.new(@system, allow_user_install: true).load.path
  end

  def test_a_user_install_is_refused_unless_the_application_opted_in
    @system.probes = { USER_PATH => 0 }
    @system.statuses = USER_INSTALL.dup

    refused("The HkdfGuard native library is installed only for this user, at '#{USER_PATH}', which is loaded only " \
            "when the application opts in with HkdfGuard::Native::Interop.allow_mac_user_install before it first " \
            "uses the library: another process of this user could replace that library as it is loaded, so it is " \
            "for developer machines. Install it system-wide, at '#{L::SYSTEM_PATH}', for production.") { load }

    assert_empty @system.opened
  end

  def test_a_change_after_loading_unloads
    @system.identity_changes = { [L::SYSTEM_DIRECTORY, 3] => "swapped" }

    refused(/\A'#{Regexp.escape(L::SYSTEM_DIRECTORY)}' changed between being verified and being loaded/) { load }

    assert_equal [:handle], @system.closed
  end

  def test_a_change_during_verification_refuses_before_loading
    @system.identity_changes = { [L::SYSTEM_PATH, 2] => "swapped" }

    refused("'#{L::SYSTEM_PATH}' changed while the HkdfGuard native library was being verified; refusing to load " \
            "it. Try again once nothing is installing it.") { load }

    assert_empty @system.opened
  end

  def test_a_signature_failing_after_loading_unloads
    @system.signatures = [0, -67_050]

    refused(/OSStatus -67050/) { load }

    assert_equal [:handle], @system.closed
  end

  def test_another_image_loaded_unloads
    @system.loaded_image = "/tmp/evil/libhkdfguard.dylib"

    refused("dyld loaded '/tmp/evil/libhkdfguard.dylib' in place of the verified '#{L::SYSTEM_PATH}' " \
            "after it was verified; it has been unloaded and the HkdfGuard native library was not " \
            "loaded.") { load }

    assert_equal [:handle], @system.closed
  end

  def test_no_probe_export_unloads
    @system.loaded_image = nil

    refused("The library loaded for '#{L::SYSTEM_PATH}' has no 'hkdfguard_wrap_dek' export, or dyld cannot say " \
            "where it came from; it is not the HkdfGuard native library and has been unloaded.") { load }

    assert_equal [:handle], @system.closed
  end

  def test_a_revoked_certificate_refuses
    @system.revocation = I::MacOs::RevocationPolicy::CERTIFICATE_REVOKED

    refused(/has been revoked/) { load }

    assert_empty @system.opened
  end

  def test_a_shadowing_environment_is_refused_before_any_other_check
    @system.environment = { "DYLD_INSERT_LIBRARIES" => "/tmp/x.dylib" }
    @system.probes = {}

    refused(/\ADYLD_INSERT_LIBRARIES is set/) { load }
  end

  # L38: any DYLD_LIBRARY_PATH is refused, not only one holding a file of a known name today: a file
  # planted there after the check, while the signature is verified, would be what dyld loads.
  def test_any_dyld_library_path_is_refused_before_loading
    @system.environment = { "DYLD_LIBRARY_PATH" => "/opt/empty" }

    refused(/\ADYLD_LIBRARY_PATH is set, so dyld may inject code/) { load }

    assert_empty @system.opened
  end

  # L38: dyld reads its variables when the process starts; unsetting one in ENV later changes nothing.
  def test_a_variable_set_when_the_process_started_is_refused_though_unset_now
    @system.initial_environment = "HOME=#{HOME}\0DYLD_LIBRARY_PATH=/Users/shared/lib\0"

    refused("DYLD_LIBRARY_PATH was set when this process started, so dyld may have injected code into it or " \
            "substituted a library the HkdfGuard native library uses; refusing to load it. Start the process " \
            "without DYLD_LIBRARY_PATH.") { load }

    assert_empty @system.opened
  end

  # Platform

  def test_apple_silicon_and_macos_13_are_required
    loader.require_supported_platform("arm64", 22)
    loader.require_supported_platform("aarch64", 27)
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { loader.require_supported_platform("x86_64", 27) }
    assert_match(/This process is x86_64 - an Intel Mac, or an x86_64 Ruby running under Rosetta/, error.message)
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { loader.require_supported_platform("ppc", 27) }
    assert_match(/This process is ppc\.\z/, error.message)
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { loader.require_supported_platform("arm64", 21) }
    assert_equal "The HkdfGuard native KMS library requires macOS 13 or later; this is Darwin 21 (macOS 12).",
                 error.message
  end

  # Path

  def test_the_two_locations_are_the_agreed_paths
    assert_equal "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib", L::SYSTEM_PATH
    assert_equal "/Users/test/.hkdfguard/v1/libhkdfguard.dylib", L.user_path("/Users/test/")
  end

  def test_choose_path_prefers_the_system_install
    probes = { L::SYSTEM_PATH => 0, USER_PATH => 0 }
    opted_in = L.new(@system, allow_user_install: true)

    [loader, opted_in].each do |each|
      assert_equal [L::SYSTEM_PATH, true], each.choose_path(probes.method(:fetch), HOME)
    end
    assert_equal [USER_PATH, false], opted_in.choose_path({ L::SYSTEM_PATH => 20, USER_PATH => 0 }.method(:fetch), HOME)
  end

  def test_choose_path_refuses_instead_of_falling_back
    refused(/\ACould not tell whether the system-wide HkdfGuard native library '.*' exists \(lstat .* errno 13\)/) do
      loader.choose_path({ L::SYSTEM_PATH => 13 }.method(:fetch), HOME)
    end
    refused(/the per-user HkdfGuard native library .* errno 5\)/) do
      loader.choose_path({ L::SYSTEM_PATH => 2, USER_PATH => 5 }.method(:fetch), HOME)
    end
  end

  def test_with_neither_install_it_names_where_to_install
    error = assert_raises(I::NativeLibraryNotFoundError) { loader.choose_path({ L::SYSTEM_PATH => 2, USER_PATH => 2 }.method(:fetch), HOME) }
    assert_equal "The HkdfGuard native KMS library is not installed. Install it at '#{L::SYSTEM_PATH}' " \
                 "(system-wide), or - on a developer machine, with " \
                 "HkdfGuard::Native::Interop.allow_mac_user_install - at '#{USER_PATH}' (this user); " \
                 "it is never loaded from anywhere else.", error.message
    [nil, "", "relative/home"].each do |home|
      error = assert_raises(I::NativeLibraryNotFoundError) { loader.choose_path({ L::SYSTEM_PATH => 2 }.method(:fetch), home) }
      assert_equal "The HkdfGuard native KMS library is not installed. Install it at '#{L::SYSTEM_PATH}' " \
                   "(system-wide); " \
                   "it is never loaded from anywhere else.", error.message
    end
    assert_equal [L::SYSTEM_PATH, true], loader.choose_path({ L::SYSTEM_PATH => 0 }.method(:fetch), nil)
  end

  # Shadowing

  def test_every_injecting_dyld_variable_is_refused
    %w[DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_FALLBACK_FRAMEWORK_PATH].each do |name|
      assert_includes L::REFUSED_DYLD_VARIABLES, name
    end
    L::REFUSED_DYLD_VARIABLES.each do |name|
      refused("#{name} is set, so dyld may inject code into this process or substitute a library the HkdfGuard " \
              "native library uses; refusing to load it. Unset #{name}.") do
        loader.refuse_shadowing({ name => "x" }.method(:[]), {})
      end
      refused(/\A#{name} was set when this process started/) do
        loader.refuse_shadowing({}.method(:[]), { name => "x" })
      end
    end
    loader.refuse_shadowing({ "DYLD_INSERT_LIBRARIES" => "" }.method(:[]), { "DYLD_LIBRARY_PATH" => "" })
  end

  def test_the_startup_environment_must_read_as_entries
    assert_equal({ "A" => "1=2", "B" => "" }, loader.startup_environment("A=1=2\0B=\0".b))
    assert_equal({}, loader.startup_environment(""))
    refused(/\ACould not read the environment this process started with \(sysctl KERN_PROCARGS2\)/) do
      loader.startup_environment(nil)
    end
    ["A=1", "A=1\0\0", "=1\0", "no value\0"].each do |block|
      refused(/\AThe environment this process started with \(sysctl KERN_PROCARGS2\) doesn't read as NAME=value/) do
        loader.startup_environment(block)
      end
    end
  end

  # The real system call, on macOS: a child started with a variable set sees it in its startup
  # environment after ENV has dropped it.
  def test_the_system_reads_the_environment_the_process_started_with
    skip "macOS only" unless RUBY_PLATFORM.include?("darwin")

    script = 'ENV.delete("HKDFGUARD_STARTUP_PROBE"); $stdout.write(HkdfGuard::Native::Interop::MacOs::System.' \
             'read_initial_environment.split("\\0").grep(/\\AHKDFGUARD_STARTUP_PROBE=/).join)'
    includes = $LOAD_PATH.flat_map { |directory| ["-I", directory] }
    command = [RbConfig.ruby, *includes, "-rhkdfguard/native/interop", "-e", script]
    output = IO.popen([{ "HKDFGUARD_STARTUP_PROBE" => "set at start" }, *command], &:read)

    assert_equal "HKDFGUARD_STARTUP_PROBE=set at start", output
  end

  # Version and Mach-O

  def test_verify_version
    assert_nil loader.verify_version("/l", self.class.mach_o(version: 0x0000_0904))
    assert_nil loader.verify_version("/l", self.class.mach_o(version: 0x0001_0000))
    refused("'/l' is HkdfGuard native library version 0.9.3, older than the minimum this package accepts (0.9.4); " \
            "install a current release.") { loader.verify_version("/l", self.class.mach_o(version: 0x0000_0903)) }
    refused("'/l' is not an arm64 Mach-O library whose version can be read; refusing to load it.") do
      loader.verify_version("/l", "nope".b)
    end
    refused(%r{\A'/l' is a universal \(fat\) file}) do
      loader.verify_version("/l", [0xCAFEBABE].pack("N") + self.class.mach_o)
    end
  end

  def test_universal
    assert L.universal?([0xCAFEBABF, 0].pack("N2"))
    refute L.universal?(self.class.mach_o)
    refute L.universal?("\xCA\xFE".b)
  end

  def test_read_library_takes_the_first_id_and_every_dylib_naming_command
    extra = [self.class.dylib_command(L::LC_ID_DYLIB, "second", 0x0005_0000)] +
            L::LOAD_COMMANDS_NAMING_A_DYLIB.drop(1).each_with_index.map do |id, i|
              self.class.dylib_command(id, "/l/d#{i}", 0)
            end +
            [[0x19, 16, 0, 0].pack("V4")]
    version, dependencies = L.read_library(self.class.mach_o(dependencies: ["/l/first"], extra: extra))

    assert_equal 0x0000_0904, version
    assert_equal ["/l/first", "/l/d0", "/l/d1", "/l/d2", "/l/d3"], dependencies
    assert_equal "0.9.4", L.format_version(version)
    assert_nil L.format_version(nil)
  end

  def test_read_library_refuses_malformed_input
    good = self.class.mach_o
    header = ->(**changes) { good.dup.tap { |h| changes.each { |at, value| h[at * 4, 4] = [value].pack("V") } } }
    id_command = 32 # the first command's offset
    dependency = id_command + good.unpack1("V", offset: id_command + 4)
    lone = ->(command) { [L::MACH_MAGIC_64, L::CPU_TYPE_ARM64, 0, 6, 1, command.bytesize, 0, 0].pack("V8") + command }
    cases = {
      "short" => "x" * 31,
      "not mach-o" => header.call(0 => 0xFEEDFACE),
      "not arm64" => header.call(1 => 0x01000007),
      "commands past the head" => header.call(5 => good.bytesize),
      "too many commands" => header.call(4 => 1000),
      "a command past the end" => header.call(4 => 3),
      "command size under 8" => good.dup.tap { |h| h[id_command + 4, 4] = [4].pack("V") },
      "command size unaligned" => good.dup.tap { |h| h[id_command + 4, 4] = [12].pack("V") },
      "command past its table" => good.dup.tap { |h| h[id_command + 4, 4] = [4096].pack("V") },
      "id command too short" => lone.call([L::LC_ID_DYLIB, 16, 0, 0].pack("V4")),
      "load command too short" => lone.call([0xC, 16, 0, 0].pack("V4")),
      "name inside the command header" => good.dup.tap { |h| h[dependency + 8, 4] = [8].pack("V") },
      "name past the command" => good.dup.tap { |h| h[dependency + 8, 4] = [4096].pack("V") },
      "no id command" => [L::MACH_MAGIC_64, L::CPU_TYPE_ARM64, 0, 6, 0, 0, 0, 0].pack("V8")
    }

    cases.each { |name, head| assert_nil L.read_library(head.b), name }
  end

  # Identity

  def test_identity_paths_and_parent_of
    assert_equal [L::SYSTEM_PATH, L::SYSTEM_DIRECTORY, "/Library/Application " \
                                                       "Support/HkdfGuard"], L.identity_paths(L::SYSTEM_PATH)
    assert_equal ["/a", "/", nil], [L.parent_of("/a/b/"), L.parent_of("/a"), L.parent_of("/")]
    assert_equal "/", L.parent_of("relative")
  end

  def test_a_path_that_cannot_be_examined_is_refused
    @system.identity_error = Errno::EACCES.new("lstat")

    refused(/\A'#{Regexp.escape(L::SYSTEM_PATH)}' or its directory could not be examined \(Permission denied - lstat\)/) { load }
    @system.identity_error = IOError.new("closed")
    refused(/could not be examined \(closed\)/) { load }
  end

  # Location

  def test_standard_installs_pass
    assert_nil verify(SYSTEM_INSTALL, L::SYSTEM_PATH, SYSTEM_OWNERS)
    assert_nil verify(USER_INSTALL, USER_PATH, USER_OWNERS)
  end

  def test_a_system_install_owned_by_a_user_is_refused
    statuses = SYSTEM_INSTALL.merge(L::SYSTEM_DIRECTORY => self.class.dir(USER, STAFF, 0o755))
    refused("'#{L::SYSTEM_DIRECTORY}' is owned by uid 501; the HkdfGuard native library is only loaded from a " \
            "location owned by root.") do
      verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS)
    end
  end

  def test_a_user_install_owned_by_another_user_is_refused
    statuses = USER_INSTALL.merge(USER_PATH => self.class.file(502, STAFF, 0o644))
    refused(/owned by uid 502; .* owned by root or the current user\.\z/) { verify(statuses, USER_PATH, USER_OWNERS) }
  end

  def test_any_world_writable_component_is_refused
    SYSTEM_INSTALL.each do |path, status|
      statuses = SYSTEM_INSTALL.merge(path => status.with(permissions: status.permissions | 0o002))
      refused("'#{path}' is writable by every user; the HkdfGuard native library is only loaded from a location only " \
              "its owner can modify.") { verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS) }
    end
  end

  def test_group_write_is_allowed_only_to_admins_on_the_shared_system_directories_if_sticky
    refused(/\A'#{Regexp.escape(HOME)}' is writable by group 20;/) do
      verify(USER_INSTALL.merge(HOME => self.class.dir(USER, STAFF, 0o770)), USER_PATH, USER_OWNERS)
    end
    shared = "/, /Library, /Library/Application Support, /Users"
    advice = Regexp.escape("only if sticky: #{shared}). Remove group write (chmod g-w).")
    refused(%r{\A'/' is writable by group 20;.*#{advice}\z}) do
      verify(SYSTEM_INSTALL.merge("/" => self.class.dir(ROOT, STAFF, 0o1775)), L::SYSTEM_PATH, SYSTEM_OWNERS)
    end

    # Without the sticky bit an administrator could rename the install's folder aside with no password.
    ["/", "/Library", "/Library/Application Support"].product([WHEEL, ADMIN]).each do |path, group|
      sticky = SYSTEM_INSTALL.merge(path => self.class.dir(ROOT, group, 0o1775))

      assert_nil verify(sticky, L::SYSTEM_PATH, SYSTEM_OWNERS)
      refused(/\A'#{Regexp.escape(path)}' is writable by group #{group};/) do
        verify(SYSTEM_INSTALL.merge(path => self.class.dir(ROOT, group, 0o775)), L::SYSTEM_PATH, SYSTEM_OWNERS)
      end
    end

    assert_nil verify(USER_INSTALL.merge("/Users" => self.class.dir(ROOT, ADMIN, 0o1775)), USER_PATH, USER_OWNERS)
    refused(%r{\A'/Users' is writable by group 80;}) do
      verify(USER_INSTALL.merge("/Users" => self.class.dir(ROOT, ADMIN, 0o775)), USER_PATH, USER_OWNERS)
    end
    [L::SYSTEM_DIRECTORY, L::SYSTEM_PATH].each do |path|
      statuses = SYSTEM_INSTALL.merge(path => SYSTEM_INSTALL[path].with(group_id: ADMIN, permissions: 0o1775))
      refused(/\A'#{Regexp.escape(path)}' is writable by group 80;/) { verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS) }
    end
  end

  def test_symbolic_links_and_special_files_are_refused
    statuses = SYSTEM_INSTALL.merge("/Library" => self.class.dir(ROOT, WHEEL, 0o755).with(type: :symbolic_link))
    refused("'/Library' is not a directory (it is a symbolic link); the library is only loaded through a real path.") do
      verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS)
    end
    statuses = SYSTEM_INSTALL.merge(L::SYSTEM_DIRECTORY => self.class.file(ROOT, WHEEL, 0o755))
    refused(/\(it is a regular file\)/) { verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS) }
    statuses = SYSTEM_INSTALL.merge(L::SYSTEM_PATH => self.class.dir(ROOT, WHEEL, 0o755))
    refused("'#{L::SYSTEM_PATH}' is not a regular file (it is a " \
            "directory).") { verify(statuses, L::SYSTEM_PATH, SYSTEM_OWNERS) }
  end

  def grant(statuses, path, group, id)
    statuses.merge(path => statuses[path].with(acl_write_grants: [I::AclWriteGrant.new(group: group, id: id)]))
  end

  def test_acl_grants
    refused("'#{L::SYSTEM_DIRECTORY}' has an access control list entry that lets uid 501 change it; the HkdfGuard " \
            "native " \
            "library is only loaded from a location only its owner can modify. Remove the entry (chmod -a).") do
      verify(grant(SYSTEM_INSTALL, L::SYSTEM_DIRECTORY, false, USER), L::SYSTEM_PATH, SYSTEM_OWNERS)
    end
    refused(/lets group 80 change it/) { verify(grant(SYSTEM_INSTALL, L::SYSTEM_PATH, true, ADMIN), L::SYSTEM_PATH, SYSTEM_OWNERS) }
    unknown = SYSTEM_INSTALL.merge(L::SYSTEM_PATH => SYSTEM_INSTALL[L::SYSTEM_PATH].with(acl_write_grants: [I::AclWriteGrant::UNKNOWN]))
    refused(/lets an unresolvable principal change it/) { verify(unknown, L::SYSTEM_PATH, SYSTEM_OWNERS) }

    # Even on a sticky system directory ("/" here): the entry can grant deleting what is in it.
    ["/", "/Library", "/Library/Application Support"].product([WHEEL, ADMIN]).each do |path, group|
      refused(/\A'#{Regexp.escape(path)}' has an access control list entry that lets group #{group} change it/) do
        verify(grant(SYSTEM_INSTALL, path, true, group), L::SYSTEM_PATH, SYSTEM_OWNERS)
      end
    end

    assert_nil verify(grant(USER_INSTALL, USER_PATH, false, USER), USER_PATH, USER_OWNERS)
    assert_nil verify(grant(USER_INSTALL, USER_PATH, false, ROOT), USER_PATH, USER_OWNERS)
  end

  # Signature

  def test_the_code_requirement_pins_the_team
    assert_includes L::CODE_REQUIREMENT, 'certificate leaf[subject.OU] = "MFW3T8R8J3"'
    assert_includes L::CODE_REQUIREMENT, 'identifier "libhkdfguard"'
  end

  def test_verify_signature
    assert_nil loader.verify_signature("/l", 0)
    refused("'/l' is not validly signed by the HkdfGuard team (MFW3T8R8J3); code signature check failed with " \
            "OSStatus -67062.") do
      loader.verify_signature("/l", -67_062)
    end
  end
end
