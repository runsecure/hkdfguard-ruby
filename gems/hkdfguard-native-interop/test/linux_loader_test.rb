# frozen_string_literal: true

require_relative "test_helper"
require_relative "linux_loader_test_case"

class LinuxLoaderTest < Minitest::Test
  include LinuxLoaderTestCase

  def test_a_standard_install_loads
    library = loader.load

    assert_equal [:handle, LIBRARY, "0.9.4"], [library.handle, library.path, library.version]
    assert_equal ["/usr/lib64/ld-linux-x86-64.so.2", LIBRARY, {}], @system.listed
    assert_empty @system.closed
  end

  # An RPM host: the library in /usr/lib64, rpm, and no dpkg.
  def rpm_host(owner)
    library = "/usr/lib64/libhkdfguard.so.1"
    @system.probes = { library => 0 }
    @system.statuses[library] = self.class.file
    @system.statuses.delete("/var/lib/dpkg")
    @system.statuses["/usr/bin"] = self.class.dir
    @system.statuses["/usr/bin/rpm"] = self.class.file(0, 0o755)
    @system.image = library
    @system.owners = { library => owner }
    library
  end

  def test_the_rpm_location_is_used_when_there_is_no_multiarch_one
    library = rpm_host("hkdfguard-libs 0.9.4\n")
    loaded = loader.load

    assert_equal [library, "0.9.4"], [loaded.path, loaded.version]
    assert_equal [["/usr/bin/rpm", library]], @system.owner_queries
  end

  # Version

  # The library with a note stating version, and nothing it depends on.
  def state_version(version)
    @system.files[LIBRARY] = LinuxElfTest.note_image(LinuxElfTest.version_note(version))
  end

  def test_the_version_the_library_states_decides_whatever_a_package_records
    state_version("0.9.3")
    refused(/ is HkdfGuard native library version 0\.9\.3, older than the minimum/) { loader.load }
    state_version("latest")
    refused(/states a version this gem can't read, "latest"/) { loader.load }
    @system.files[LIBRARY] = "not ELF" * 20
    refused(/is not a well-formed ELF shared object/) { loader.load }
    @system.files[LIBRARY] = Errno::EIO.new
    refused(/\ACould not read the version '#{Regexp.escape(LIBRARY)}' states: /) { loader.load }

    assert_nil @system.listed

    state_version("0.9.5")
    ["", @system.package_status.sub("0.9.4", "0.9.0"), Errno::EIO.new].each do |record|
      @system.package_status = record

      assert_equal "0.9.5", loader.load.version
    end
    assert_empty @system.owner_queries
  end

  def test_a_package_recorded_at_a_release_that_states_its_version_isnt_the_file
    @system.package_status = @system.package_status.sub("0.9.4", "0.9.5")
    refused(/\AThe installed libhkdfguard1 package is version 0\.9\.5-1, but .* the file is not that package's/) do
      loader.load
    end

    assert_nil @system.listed
  end

  def test_rpm_isnt_asked_when_dpkg_has_the_package
    loader.load

    assert_empty @system.owner_queries
  end

  def test_rpm_is_asked_about_the_path_the_library_was_found_at_too
    library = rpm_host(nil)
    real = "/usr/lib64/libhkdfguard.so.1.0"
    @system.statuses[library] = self.class.link
    @system.links[library] = "libhkdfguard.so.1.0"
    @system.statuses[real] = self.class.file
    @system.image = real
    @system.owners = { library => "libhkdfguard1 0.9.4\n", real => "other 1.0\n" }

    assert_equal "0.9.4", loader.load.version
    assert_equal [["/usr/bin/rpm", real], ["/usr/bin/rpm", library]], @system.owner_queries
  end

  def test_an_old_or_unrecorded_library_is_refused_before_anything_is_loaded
    @system.package_status = @system.package_status.sub("0.9.4", "0.9.3")
    refused(/\A'#{Regexp.escape(LIBRARY)}' is HkdfGuard native library version 0\.9\.3-1 .* older than the minimum/) do
      loader.load
    end

    @system.package_status = ""
    refused(/neither dpkg nor rpm records it/) { loader.load } # no rpm on this host

    library = rpm_host("hkdfguard-libs 0.9.3\n")
    refused(/'#{Regexp.escape(library)}' .* older than the minimum/) { loader.load }
    @system.owners = {}
    refused(/neither dpkg nor rpm records it/) { loader.load }

    assert_nil @system.listed
    assert_empty @system.closed
  end

  def test_a_package_record_that_cant_be_trusted_or_read_is_refused
    @system.package_status = Errno::EIO.new
    refused(%r{\ACould not read '/var/lib/dpkg/status' to find the installed libhkdfguard1 package's version: }) do
      loader.load
    end

    @system.package_status = Struct.new(:bytesize).new((256 * 1024 * 1024) + 1)
    def (@system.package_status).byteslice(*) = self
    refused(%r{\A'/var/lib/dpkg/status' is larger than 268435456 bytes}) { loader.load }

    @system.statuses["/var/lib/dpkg/status"] = self.class.file(1000)
    refused(%r{\A'/var/lib/dpkg/status' is owned by uid 1000}) { loader.load }

    rpm_host("hkdfguard-libs 0.9.4\n")
    @system.statuses["/usr/bin/rpm"] = self.class.file(1000, 0o755)
    refused(%r{\A'/usr/bin/rpm' is owned by uid 1000}) { loader.load }

    assert_empty @system.owner_queries
  end

  def test_a_different_image_unloads
    @system.image = "/usr/lib/x86_64-linux-gnu/libc.so.6"

    refused(%r{\AThe dynamic linker bound '#{Regexp.escape(LIBRARY)}' to '/usr/lib/x86_64-linux-gnu/libc.so.6'}) do
      loader.load
    end

    assert_equal [:handle], @system.closed
  end

  def test_no_probe_export_unloads
    @system.image = nil

    refused(/has no 'hkdfguard_wrap_dek' export, or the dynamic linker cannot say where it came from/) { loader.load }

    assert_equal [:handle], @system.closed
  end

  def test_an_untrusted_dependency_after_loading_unloads
    @system.loaded_paths["libtss2-esys.so.0"] = "/home/eve/libtss2-esys.so.0"
    @system.statuses["/home"] = self.class.dir
    @system.statuses["/home/eve"] = self.class.dir(1000)

    refused(%r{\AThe\ HkdfGuard\ native\ library's\ dependency\ 'libtss2-esys.so.0'
             \ \(needed\ by\ '#{Regexp.escape(LIBRARY)}'\)\ was\ loaded\ from\ '/home/eve/libtss2-esys.so.0',
             \ which\ is\ not\ trusted:\ '/home/eve'\ is\ owned\ by\ uid\ 1000}x) do
      loader.load
    end

    assert_equal [:handle], @system.closed
  end

  def test_an_untrusted_listing_refuses_before_loading
    @system.listing += "\tlibevil.so => /tmp/libevil.so (0x1)\n"
    @system.statuses["/tmp"] = self.class.dir(0, 0o1777)

    refused(%r{\ALoading\ '#{Regexp.escape(LIBRARY)}'\ would\ also\ load\ '/tmp/libevil.so',\ which\ is\ not\ trusted;
             \ nothing\ was\ loaded:\ '/tmp'\ is\ writable}x) do
      loader.load
    end

    assert_empty @system.closed
  end

  # Location

  def test_candidates_by_architecture
    assert_equal ["/usr/lib/aarch64-linux-gnu/libhkdfguard.so.1", "/usr/lib64/libhkdfguard.so.1"],
                 L.candidate_paths("aarch64")
    assert_equal L.candidate_paths("x86_64"), L.candidate_paths("amd64")
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) { L.candidate_paths("riscv64") }
    assert_equal "The HkdfGuard native KMS library is built for x64 and arm64 Linux only; this process is riscv64.",
                 error.message
  end

  def test_choose_path
    candidates = L.candidate_paths("x86_64")

    assert_equal candidates[1],
                 loader.choose_path(candidates, { candidates[0] => 20, candidates[1] => 0 }.method(:fetch))
    refused(/\ACould\ not\ tell\ whether\ the\ HkdfGuard\ native\ library\ '#{Regexp.escape(candidates[0])}'
             \ exists\ \(statx\ failed\ with\ errno\ 13\)/x) do
      loader.choose_path(candidates, { candidates[0] => 13 }.method(:fetch))
    end
    error = assert_raises(I::NativeLibraryNotFoundError) { loader.choose_path(candidates, ->(_) { 2 }) }
    assert_equal "The HkdfGuard native KMS library is not installed. Install the libhkdfguard1 package " \
                 "(hkdfguard-libs " \
                 "on RPM distributions); it is loaded only from '#{candidates[0]}' or " \
                 "'#{candidates[1]}'.", error.message
  end

  # Path integrity

  def test_resolve_follows_root_owned_links_and_dot_segments
    assert_equal "/usr/lib64/ld-linux-x86-64.so.2", loader.resolve_trusted("/lib64/ld-linux-x86-64.so.2", :regular_file)
    assert_equal LIBRARY,
                 loader.resolve_trusted("/usr/./lib//x86_64-linux-gnu/../x86_64-linux-gnu/libhkdfguard.so.1",
                                        :regular_file)
    @system.links["/lib64"] = "/usr/lib64"

    assert_equal "/usr/lib64", loader.resolve_trusted("/lib64", :directory)
    assert_equal "/", loader.resolve_trusted("/..", :directory)
  end

  def test_resolve_refuses
    refused("'lib/x' is not an absolute path; the HkdfGuard native library and its dependencies are only trusted at " \
            "absolute paths.") do
      loader.resolve_trusted("lib/x", :regular_file)
    end
    refused("'/usr/lib/x' does not exist (resolving '/usr/lib/x').") do
      loader.resolve_trusted("/usr/lib/x", :regular_file)
    end

    assert_nil loader.resolve_trusted("/usr/lib/x/y", :directory, allow_missing: true)
    refused("'#{LIBRARY}/x' runs through '#{LIBRARY}', which is not a directory.") do
      loader.resolve_trusted("#{LIBRARY}/x", :regular_file)
    end
    refused("'/usr/lib' resolves to '/usr/lib', which is a directory, not a regular file.") do
      loader.resolve_trusted("/usr/lib", :regular_file)
    end
    @system.statuses["/dev"] = self.class.dir
    @system.statuses[File::NULL] = I::FileStatus.new(owner_id: 0, group_id: 0, permissions: 0o666, type: :other)
    @system.statuses["/dev/zero"] = I::FileStatus.new(owner_id: 0, group_id: 0, permissions: 0o644, type: :other)
    refused(/is a special file, not a directory\.\z/) { loader.resolve_trusted("/dev/zero", :directory) }
  end

  def test_resolve_checks_every_component_and_link
    @system.statuses["/usr/lib"] = self.class.dir(0, 0o775)
    refused("'/usr/lib' is writable by its group or by every user; the HkdfGuard native library and its dependencies " \
            "are only trusted in locations only root can modify.") do
      loader.resolve_trusted(LIBRARY, :regular_file)
    end
    @system.statuses["/usr/lib"] = self.class.dir(5)
    refused(%r{\A'/usr/lib' is owned by uid 5;}) { loader.resolve_trusted(LIBRARY, :regular_file) }
    @system.statuses["/lib64"] = self.class.link(1000)
    refused("'/lib64' is a symbolic link owned by uid 1000; only links owned by root are followed (resolving " \
            "'/lib64/x').") do
      loader.resolve_trusted("/lib64/x", :regular_file)
    end
    @system.statuses["/"] = self.class.dir(0, 0o777)
    refused(%r{\A'/' is writable}) { loader.resolve_trusted("/x", :regular_file) }
    @system.statuses.delete("/")
    refused("'/' could not be examined.") { loader.resolve_trusted("/x", :regular_file) }
  end

  def test_link_loops_and_unreadable_links_are_refused
    @system.statuses["/loop"] = self.class.link
    @system.links["/loop"] = "/loop"
    refused("'/loop' follows more than 40 symbolic links.") { loader.resolve_trusted("/loop", :regular_file) }
    @system.links.delete("/loop")
    refused("'/loop' could not be read as a symbolic link.") { loader.resolve_trusted("/loop", :regular_file) }
  end

  def test_parent_of
    assert_equal ["/", "/", "/usr"], [L.parent_of("/"), L.parent_of("/usr"), L.parent_of("/usr/lib")]
  end
end
