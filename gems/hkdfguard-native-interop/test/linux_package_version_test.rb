# frozen_string_literal: true

require_relative "test_helper"

class LinuxPackageVersionTest < Minitest::Test
  include InteropTest

  P = I::Linux::PackageVersion
  LIBRARY = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"

  # A dpkg status file holding other packages around stanza.
  def status(stanza)
    <<~STATUS
      Package: libc6
      Status: install ok installed
      Priority: optional
      Architecture: amd64
      Multi-Arch: same
      Version: 2.39-0ubuntu8.4
      Description: GNU C Library: Shared libraries
       Contains the standard libraries that are used by nearly all programs on
       the system.
       Package: libhkdfguard1
       Version: 9.9.9

      #{stanza}

      Package: zlib1g
      Status: install ok installed
      Architecture: amd64
      Version: 1:1.3.dfsg-3.1ubuntu2.1
    STATUS
  end

  def stanza(state, architecture, version)
    "Package: libhkdfguard1\nStatus: #{state}\nPriority: optional\nSection: libs\nArchitecture: #{architecture}\n" \
      "Multi-Arch: same\nVersion: #{version}\nDescription: HkdfGuard native KMS library"
  end

  def installed(version, state: "install ok installed", architecture: "amd64")
    status(stanza(state, architecture, version))
  end

  def check(status) = P.require_minimum(LIBRARY, "amd64", P.installed(status, P::PACKAGE, "amd64"))

  def refused(message, about = nil, &)
    error = assert_raises(HkdfGuard::SecurityCheckError, about, &)
    [*message, LIBRARY].each { |part| assert_includes error.message, part, about }
  end

  def test_the_minimum_is_zero_nine_four
    assert_equal [0, 9, 4], P::MINIMUM_LIBRARY_VERSION
  end

  def test_releases_from_the_minimum_that_have_no_note_are_accepted
    { "0.9.4" => "0.9.4", "0.9.4-1" => "0.9.4", "0.9.4-1ubuntu1~24.04" => "0.9.4", "1:0.9.4-1" => "0.9.4",
      "0.9.4+build.7-1" => "0.9.4", "0.9.4.1" => "0.9.4", "0.9.5~rc1" => "0.9.5" }.each do |text, version|
      assert_equal version, check(installed(text)), text
    end
  end

  # From 0.9.5 on, the package's file has a version note: one without isn't the package's.
  def test_without_a_note_a_package_whose_file_would_have_one_is_refused
    %w[0.9.5 0.9.5-1 0.9.5-1~ubuntu24.04.1 0.9.10 0.10.0-1 1.0.0 1:0.9.5-1].each do |version|
      refused(["not that package's", version], version) { check(installed(version)) }
    end
  end

  def test_a_stated_version_from_the_minimum_on_is_accepted
    { "0.9.4" => "0.9.4", "0.9.5" => "0.9.5", "0.9.5-rc.1" => "0.9.5", "0.9.10" => "0.9.10", "0.10.0" => "0.10.0",
      "1.0.0-alpha-2" => "1.0.0", "65535.65535.65535" => "65535.65535.65535" }.each do |text, version|
      assert_equal version, P.require_stated(LIBRARY, text), text
    end
  end

  def test_a_stated_version_too_old_or_unreadable_is_refused
    %w[0.9.3 0.9.4-rc.1 0.8.65535 0.0.0].each do |version|
      refused(["older than the minimum", "0.9.4", version], version) { P.require_stated(LIBRARY, version) }
    end
    ["", "0.9", "0.9.5.1", "v0.9.5", "0.9.5-", "0.9.5~rc1", "0.9.5 ", "0.9.5\n", "0.9.5\0", "1:0.9.5", "+1.0.0",
     "1.0.65536", "1..0", "1.0.0-a\nb", "0.9.5\xFF".b].each do |version|
      refused("can't read", version.inspect) { P.require_stated(LIBRARY, version) }
    end
  end

  # apt-mark hold changes only the selection, the first word of Status: the package is still installed.
  def test_an_installed_package_counts_whatever_its_selection
    %w[install hold deinstall purge unknown].each do |selection|
      assert_equal "0.9.4", check(installed("0.9.4-1", state: "#{selection} ok installed")), selection
    end
    refused("older than the minimum") { check(installed("0.9.3-1", state: "hold ok installed")) }
  end

  def test_an_older_package_is_refused
    %w[0.9.3 0.9.3-9 0.9.2 0.9.1 0.9.0 0.8.65535 0.0.0 0.9.4~rc1 0.9.4~rc1-1 9:0.9.3-1].each do |version|
      refused(["older than the minimum", "0.9.4", version], version) { check(installed(version)) }
    end
  end

  def test_a_version_that_cant_be_read_is_refused
    %w[0.9 0.9. v0.9.2 0.9.x 2024.65536.1 .9.2 -1 0..2].each do |version|
      refused("not one this gem can read", version) { check(installed(version)) }
    end
  end

  def test_a_library_dpkg_has_no_installed_record_of_is_refused
    {
      "no database" => "",
      "no such package" => status("Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0"),
      "removed, config left" => installed("1.0.0", state: "deinstall ok config-files"),
      "half installed" => installed("1.0.0", state: "install ok half-installed"),
      "unpacked only" => installed("1.0.0", state: "install ok unpacked"),
      "reinstall required" => installed("1.0.0", state: "install reinstreq installed"),
      "status missing a field" => installed("1.0.0", state: "ok installed"),
      "status with extra fields" => installed("1.0.0", state: "hold ok installed extra"),
      "no status" => "Package: libhkdfguard1\nArchitecture: amd64\nVersion: 1.0.0",
      "another architecture" => installed("1.0.0", architecture: "arm64"),
      "no version" => status("Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64"),
      "a repeated version field" => status("#{stanza('install ok installed', 'amd64', '0.9.0')}\nVersion: 1.0.0"),
      "only inside a description" => "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n" \
                                     "Version: 2.39\nDescription: text\n Package: libhkdfguard1\n " \
                                     "Status: install ok installed\n Architecture: amd64\n Version: 1.0.0\n"
    }.each do |what, contents|
      refused(["can't be established", "libhkdfguard1", "rpm", "hkdfguard-libs"], what) { check(contents) }
    end
  end

  def test_the_stanza_is_the_process_architectures
    both = status("#{stanza('install ok installed', 'arm64', '0.9.1')}\n\n" \
                  "#{stanza('install ok installed', 'amd64', '0.9.4-1')}\nnot a field")

    [both, both.gsub("\n", "\r\n")].each do |contents|
      assert_equal "0.9.4-1", P.installed(contents, "libhkdfguard1", "amd64")
      assert_equal "0.9.1", P.installed(contents, "libhkdfguard1", "arm64")
      assert_equal "1:1.3.dfsg-3.1ubuntu2.1", P.installed(contents, "zlib1g", "amd64")
    end
    [["", "amd64"], ["libhkdfguard1", nil], %w[libhkdfguard amd64]].each do |package, architecture|
      assert_nil P.installed(both, package, architecture)
    end
  end

  def test_every_architecture_with_a_location_has_a_package_architecture
    assert_equal %w[amd64 arm64], I::Linux::Loader::TRIPLETS.keys.map { |cpu| P.architecture(cpu) }.uniq.sort
    assert_nil P.architecture("riscv64")
  end

  def test_rpms_answer_is_the_one_owning_packages_version_when_it_is_the_librarys
    { "hkdfguard-libs 0.9.4\n" => "0.9.4", "libhkdfguard1 1.0.0\n" => "1.0.0",
      "hkdfguard-libs 0.9.4" => "0.9.4" }.each { |output, version| assert_equal version, P.owner_version(output) }
    ["", "\n", "glibc 2.39\n", "hkdfguard-libs 0.9.4\nhkdfguard-evil 9.9.9\n",
     "hkdfguard-libs 0.9.4\nhkdfguard-libs 0.9.5\n", "hkdfguard-libs\n", "hkdfguard-libs 0.9.4 extra\n",
     "file /usr/lib64/libhkdfguard.so.1 is not owned"].each do |output|
      assert_nil P.owner_version(output), output
    end
  end
end

# The real rpm, on an RPM host: a file glibc owns stands in for the library.
class LinuxPackageOwnerTest < Minitest::Test
  include InteropTest

  P = I::Linux::PackageVersion

  def setup
    skip "No rpm at #{P::RPM_PATH}" unless I::Platform.current == :linux && File.exist?(P::RPM_PATH)

    @system = I::Linux::System.new
    @owned = "/usr/lib64/libc.so.6"
  end

  # rpm can be installed where it isn't the package manager, as on GitHub's Ubuntu runners: its database
  # is empty there, and no package owns anything.
  def test_rpm_names_the_owning_package_and_its_version
    unless system(P::RPM_PATH, "--query", "glibc", out: File::NULL, err: File::NULL)
      skip "rpm didn't install this system's glibc"
    end
    output = @system.query_package_owner(P::RPM_PATH, @owned)

    refute_nil P.owner_version(output, ["glibc"]), output
    assert_nil P.owner_version(output)
  end

  def test_a_file_no_package_owns_or_an_rpm_that_cant_run_is_no_answer
    assert_nil @system.query_package_owner(P::RPM_PATH, "/usr/lib64/no-such-library.so.1")
    assert_nil @system.query_package_owner("/usr/bin/no-such-rpm", @owned)
  end
end
