# frozen_string_literal: true

require_relative "test_helper"
require_relative "linux_loader_test_case"

# What the environment and the executable tell the dynamic linker to load from.
class LinuxLoaderEnvironmentTest < Minitest::Test
  include LinuxLoaderTestCase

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
