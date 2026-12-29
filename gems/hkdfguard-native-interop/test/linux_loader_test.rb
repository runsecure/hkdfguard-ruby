# frozen_string_literal: true

require_relative "test_helper"
require_relative "linux_elf_test"

class LinuxLoaderTest < Minitest::Test
  include InteropTest

  L = I::Linux::Loader
  LIBRARY = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"
  INTERPRETER = "/lib64/ld-linux-x86-64.so.2"

  def self.dir(owner = 0, mode = 0o755)
    I::FileStatus.new(owner_id: owner, group_id: 0, permissions: mode, type: :directory)
  end

  def self.file(owner = 0, mode = 0o644)
    I::FileStatus.new(owner_id: owner, group_id: 0, permissions: mode, type: :regular_file)
  end

  def self.link(owner = 0) = I::FileStatus.new(owner_id: owner, group_id: 0, permissions: 0o777, type: :symbolic_link)

  # A Debian-like system: /lib64 a link to usr/lib64, the library and its dependencies root's.
  class FakeSystem
    attr_accessor :architecture, :environment, :initial, :statuses, :links, :probes, :listing, :images, :needed,
                  :loaded_paths, :image, :files, :package_status, :owners
    attr_reader :closed, :listed, :owner_queries

    def initialize
      @architecture = "x86_64"
      @environment = {}
      @initial = "PATH=/usr/bin\0".b
      @statuses = {
        "/" => LinuxLoaderTest.dir, "/usr" => LinuxLoaderTest.dir, "/usr/lib" => LinuxLoaderTest.dir,
        "/usr/lib/x86_64-linux-gnu" => LinuxLoaderTest.dir, "/lib64" => LinuxLoaderTest.link,
        "/usr/lib64" => LinuxLoaderTest.dir, LIBRARY => LinuxLoaderTest.file,
        "/usr/lib64/ld-linux-x86-64.so.2" => LinuxLoaderTest.file,
        "/usr/lib/x86_64-linux-gnu/libc.so.6" => LinuxLoaderTest.file,
        "/usr/lib/x86_64-linux-gnu/libtss2-esys.so.0" => LinuxLoaderTest.file,
        "/var" => LinuxLoaderTest.dir, "/var/lib" => LinuxLoaderTest.dir, "/var/lib/dpkg" => LinuxLoaderTest.dir,
        "/var/lib/dpkg/status" => LinuxLoaderTest.file
      }
      @package_status = "Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64\n" \
                        "Version: 0.9.4-1\n"
      @owners = {}
      @owner_queries = []
      @links = { "/lib64" => "usr/lib64" }
      @probes = { LIBRARY => 0 }
      @listing = "\tlinux-vdso.so.1 (0x00007ffd)\n\tlibc.so.6 => /usr/lib/x86_64-linux-gnu/libc.so.6 (0x7f01)\n" \
                 "\tlibtss2-esys.so.0 => /usr/lib/x86_64-linux-gnu/libtss2-esys.so.0 (0x7f02)\n" \
                 "\t#{INTERPRETER} (0x7f03)\n"
      @files = { "/proc/self/exe" => LinuxElfTest::Image.new(interpreter: INTERPRETER, needed: ["libc.so.6"]).bytes }
      @needed = { LIBRARY => ["libc.so.6", "libtss2-esys.so.0"],
                  "/usr/lib/x86_64-linux-gnu/libtss2-esys.so.0" => ["libc.so.6"] }
      @loaded_paths = { "libc.so.6" => "/usr/lib/x86_64-linux-gnu/libc.so.6",
                        "libtss2-esys.so.0" => "/usr/lib/x86_64-linux-gnu/libtss2-esys.so.0" }
      @image = :expected
      @closed = []
    end

    def env(name) = @environment[name]
    def probe(path) = @probes.fetch(path, L::ENOENT)
    def status(path) = @statuses[path]
    def read_link(path) = @links[path]
    def initial_environment = @initial

    def read_at(path, offset, count)
      data = @files.fetch(path) do
        image = LinuxElfTest::Image.new(interpreter: nil, needed: @needed.fetch(path, []))
        image.bytes
      end
      bytes = data.byteslice(offset, count)
      bytes && bytes.bytesize == count ? bytes : nil
    end

    def list_dependencies(interpreter, library, environment)
      @listed = [interpreter, library, environment]
      @listing
    end

    def read_file(_path, limit)
      raise @package_status if @package_status.is_a?(Exception)

      @package_status.byteslice(0, limit)
    end

    def query_package_owner(rpm, path)
      @owner_queries << [rpm, path]
      @owners[path]
    end

    def open_library(_path) = :handle

    def image_path(_handle, export)
      (@image == :expected ? LIBRARY : @image).then { export == L::PROBE_EXPORT ? _1 : nil }
    end

    def loaded_path_of(name) = @loaded_paths[name]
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

  # Environment

  def startup(block) = loader.startup_environment(block.b)

  def test_startup_environment_reads_name_value_entries
    assert_equal [%w[A 1], ["B", "x=y"], ["EMPTY", ""]], startup("A=1\0B=x=y\0EMPTY=\0")
    assert_equal [], startup("")
  end

  def test_a_startup_environment_that_isnt_name_value_entries_is_refused
    ["ruby: my title\0", "\0\0\0\0", "A=1\0\0B=2\0", "=x\0", "A=1", "A=1\0title"].each do |block|
      refused(%r{\AThe environment this process started with \(/proc/self/environ\) doesn't read as NAME=value }) do
        startup(block)
      end
    end
  end

  def test_an_unreadable_startup_environment_refuses_the_load
    refused("Could not read the environment this process started with (/proc/self/environ), so where the dynamic " \
            "linker was told to load from can't be checked; refusing to load the HkdfGuard native library.") do
      loader.startup_environment(nil)
    end
    @system.initial = nil
    @system.environment = {}

    refused(/\ACould not read the environment this process started with/) { loader.load }
    @system.initial = "ruby: a long process title".b

    refused(/doesn't read as NAME=value entries/) { loader.load }
  end

  def test_read_environment_merges_the_initial_and_current_values
    initial = startup("LD_LIBRARY_PATH=/opt/a\0LD_PRELOAD=/opt/p.so\0HOME=/root\0LD_LIBRARY_PATH=/opt/b\0")
    current = { "LD_LIBRARY_PATH" => "/opt/a", "LD_AUDIT" => "/opt/audit.so" }

    values = loader.read_environment(current.method(:[]), initial)

    assert_equal({ "LD_LIBRARY_PATH" => ["/opt/a", "/opt/b"], "LD_PRELOAD" => ["/opt/p.so"],
                   "LD_AUDIT" => ["/opt/audit.so"] }, values)
    assert_equal({ "LD_LIBRARY_PATH" => [], "LD_PRELOAD" => [], "LD_AUDIT" => [] },
                 loader.read_environment(->(_) {}, []))
  end

  def test_a_non_utf8_initial_value_is_refused
    refused(/\ALD_PRELOAD was set, when this process started, to a value that isn't valid UTF-8/) do
      loader.read_environment(->(_) {}, startup("LD_PRELOAD=/opt/\xFF.so\0"))
    end

    assert_equal({ "LD_LIBRARY_PATH" => [], "LD_PRELOAD" => [], "LD_AUDIT" => [] },
                 loader.read_environment(->(_) {}, startup("OTHER=\xFF\0")))
  end

  def env(**values)
    { "LD_LIBRARY_PATH" => [], "LD_PRELOAD" => [], "LD_AUDIT" => [] }.merge(values.transform_keys(&:to_s))
  end

  def test_verify_environment_checks_every_location
    seen = []
    loader.verify_environment(env(LD_LIBRARY_PATH: ["", "/opt/a;/opt/b"], LD_PRELOAD: ["libx.so /opt/p.so:"],
                                  LD_AUDIT: ["/opt/au.so"])) { |path, type| seen << [path, type] }

    assert_equal [["/opt/a", :directory], ["/opt/b", :directory], ["/opt/p.so", :regular_file],
                  ["/opt/au.so", :regular_file]], seen
  end

  def test_verify_environment_refuses
    refused("LD_LIBRARY_PATH ('/opt/a::/opt/b') contains an empty entry, which means the working directory; the " \
            "dynamic linker could load the HkdfGuard native library's dependencies from there. Refusing to load it.") do
      loader.verify_environment(env(LD_LIBRARY_PATH: ["/opt/a::/opt/b"])) { nil }
    end
    refused(%r{\ALD_PRELOAD \('\$ORIGIN/x.so'\) contains '\$ORIGIN/x.so', which uses a dynamic string token}) do
      loader.verify_environment(env(LD_PRELOAD: ["$ORIGIN/x.so"])) { nil }
    end
    refused(%r{\ALD_AUDIT \('lib/a.so'\) contains 'lib/a.so', which is relative to the working directory}) do
      loader.verify_environment(env(LD_AUDIT: ["lib/a.so"])) { nil }
    end
    refused("LD_LIBRARY_PATH ('/home/eve') names '/home/eve', which the dynamic linker could load the HkdfGuard " \
            "native library's dependencies from: nope Remove it from LD_LIBRARY_PATH, or make it a location only " \
            "root can modify.") do
      loader.verify_environment(env(LD_LIBRARY_PATH: ["/home/eve"])) { raise HkdfGuard::SecurityCheckError, "nope" }
    end
  end

  def test_an_untrusted_environment_refuses_the_load
    @system.environment = { "LD_LIBRARY_PATH" => "/home/eve/lib" }
    @system.statuses["/home"] = self.class.dir
    @system.statuses["/home/eve"] = self.class.dir(1000)

    refused(%r{\ALD_LIBRARY_PATH \('/home/eve/lib'\) names '/home/eve/lib'}) { loader.load }
  end

  def test_a_missing_environment_location_is_allowed
    @system.environment = { "LD_LIBRARY_PATH" => "/usr/lib/nothing-here" }

    assert_equal LIBRARY, loader.load.path
  end

  # Listing

  def test_listing_environment
    initial = startup("LD_LIBRARY_PATH=/a\0LD_AUDIT=/x.so\0LD_PRELOAD=/p.so\0LD_LIBRARY_PATH=/b\0JUNK=1\0")

    assert_equal({ "LD_LIBRARY_PATH" => "/b", "LD_PRELOAD" => "/p.so" }, loader.listing_environment(initial))
    assert_equal({}, loader.listing_environment([]))
    refused(/\ALD_PRELOAD in this process's startup environment is not valid UTF-8/) do
      loader.listing_environment(startup("LD_PRELOAD=\xFF\0"))
    end
  end

  # The executable's DT_RPATH

  def executable(rpath: nil, runpath: nil)
    @system.files["/proc/self/exe"] = LinuxElfTest::Image.new(interpreter: INTERPRETER, needed: ["libc.so.6"],
                                                              rpath: rpath, runpath: runpath).bytes
  end

  def test_a_user_writable_rpath_directory_refuses_before_anything_is_opened
    executable(rpath: "/usr/lib:/home/eve/lib")
    @system.statuses["/home"] = self.class.dir
    @system.statuses["/home/eve"] = self.class.dir(1000)
    opened = false
    @system.define_singleton_method(:open_library) { |_| (opened = true) && :handle }

    error = refused(%r{\AThis process's executable's DT_RPATH \('/usr/lib:/home/eve/lib'\) names '/home/eve/lib'}) do
      loader.load
    end

    assert_match(/Run a Ruby built without DT_RPATH \(or with DT_RUNPATH/, error.message)
    refute opened
    assert_nil @system.listed
  end

  def test_an_rpath_of_trusted_or_missing_directories_loads
    executable(rpath: "/usr/lib:/work/.build/ruby/lib")

    assert_equal LIBRARY, loader.load.path
  end

  def test_a_runpath_beside_the_rpath_makes_glibc_ignore_it
    executable(rpath: "/home/eve/lib", runpath: "/usr/lib")
    @system.statuses["/home"] = self.class.dir
    @system.statuses["/home/eve"] = self.class.dir(1000)

    assert_equal LIBRARY, loader.load.path
    executable(runpath: "/home/eve/lib")

    assert_equal LIBRARY, loader.load.path
  end

  def test_origin_in_the_rpath_is_the_executables_directory
    @system.links["/proc/self/exe"] = "/usr/bin/ruby"
    @system.statuses["/usr/bin"] = self.class.dir
    executable(rpath: "$ORIGIN/../lib:${ORIGIN}/../lib/x86_64-linux-gnu")

    assert_equal LIBRARY, loader.load.path
    @system.links["/proc/self/exe"] = "/home/eve/bin/ruby"
    @system.statuses["/home"] = self.class.dir
    @system.statuses["/home/eve"] = self.class.dir(1000)

    refused(%r{\AThis process's executable's DT_RPATH \('\$ORIGIN/../lib:.*'\) names '/home/eve/bin/../lib'}) do
      loader.load
    end
  end

  def test_rpath_entries_that_cant_be_checked_are_refused
    { ":/usr/lib" => "an empty entry, which means the working directory",
      "/usr/$LIB" => "'/usr/$LIB', which uses a dynamic string token",
      "$ORIGINAL/lib" => "'$ORIGINAL/lib', which uses a dynamic string token",
      "lib" => "'lib', which is relative to the working directory" }.each do |rpath, why|
      executable(rpath: rpath)
      refused(/\AThis process's executable's DT_RPATH \('#{Regexp.escape(rpath)}'\) contains #{Regexp.escape(why)}/) do
        loader.load
      end
    end
    @system.links.delete("/proc/self/exe")
    executable(rpath: "$ORIGIN/lib")

    refused(/\AThis process's executable's DT_RPATH uses \$ORIGIN, but where the executable is can't be read/) do
      loader.load
    end
  end

  def test_an_unreadable_executable_refuses
    @system.files["/proc/self/exe"] = "junk".b

    refused(%r{\ACould not read this process's executable's library search path: '/proc/self/exe' is not}) do
      loader.load
    end
  end

  def test_the_listing_runs_with_the_startup_environment
    @system.initial = "LD_LIBRARY_PATH=/usr/lib\0LD_AUDIT=/usr/lib/a.so\0".b
    @system.statuses["/usr/lib/a.so"] = self.class.file
    loader.load

    assert_equal({ "LD_LIBRARY_PATH" => "/usr/lib" }, @system.listed.last)
  end

  def test_parse_listing
    output = "\t(0x0000ffff)\n\tlinux-vdso.so.1 (0x7ffd)\n\tlibc.so.6 => /lib/libc.so.6 (0x7f01)\n\t/lib/ld.so " \
             "(0x7f03)\n\n"

    assert_equal ["/lib/libc.so.6", "/lib/ld.so"], loader.parse_listing("/l", output)
    refused("The dynamic linker can't find 'libtss2-esys.so.0', which '/l' needs; refusing to load it.") do
      loader.parse_listing("/l", "\tlibtss2-esys.so.0 => not found\n")
    end
    refused("The dynamic linker's list of what '/l' would load has a line this loader doesn't understand " \
            "('statically linked'); refusing to load it.") do
      loader.parse_listing("/l", "\tstatically linked\n")
    end
    refused("The dynamic linker would load 'lib/x.so' for '/l', which is not an absolute path; refusing to load it.") do
      loader.parse_listing("/l", "\tlibx.so => lib/x.so (0x1)\n")
    end
    refused(/would load 'a b' for/) { loader.parse_listing("/l", "\ta b (0x1)\n") }
  end

  def test_the_interpreter_must_be_readable_present_and_trusted
    @system.files["/proc/self/exe"] = "junk".b
    refused(%r{\ACould not read which dynamic linker this process runs under: '/proc/self/exe' is not a well-formed}) do
      loader.verify_before_loading(LIBRARY, [])
    end

    @system.files["/proc/self/exe"] = LinuxElfTest::Image.new(interpreter: nil, needed: []).bytes
    refused("This process has no dynamic linker (a statically linked executable), so it can't be asked what " \
            "'#{LIBRARY}' would load; refusing to load it.") do
      loader.load
    end

    @system.files["/proc/self/exe"] = LinuxElfTest::Image.new(interpreter: "/tmp/ld.so").bytes
    refused(%r{\AThis process's dynamic linker '/tmp/ld.so' is not trusted, so it can't be asked what}) { loader.load }
  end

  # Dependencies

  def test_verify_dependencies_walks_the_closure_once_each
    read = []
    needed = { "/l" => %w[a b], "/a" => %w[b], "/b" => %w[a] }
    @system.statuses.merge!("/l" => self.class.file, "/a" => self.class.file, "/b" => self.class.file)
    loader.verify_dependencies("/l", ->(f) { (read << f) && needed.fetch(f) }, { "a" => "/a", "b" => "/b" }.method(:[]))

    assert_equal ["/l", "/a", "/b"], read
    refused("'/l' depends on 'c', but no loaded object answers to that name; cannot tell where it came from.") do
      loader.verify_dependencies("/l", ->(_) { ["c"] }, ->(_) {})
    end
  end
end
