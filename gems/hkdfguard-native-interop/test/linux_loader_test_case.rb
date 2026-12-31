# frozen_string_literal: true

require_relative "test_helper"
require_relative "linux_elf_test"

# What the Linux loader's tests share: a fake system, and a loader on it.
module LinuxLoaderTestCase
  include InteropTest

  L = I::Linux::Loader
  LIBRARY = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"
  INTERPRETER = "/lib64/ld-linux-x86-64.so.2"

  # Statuses for the fake system's paths.
  module Statuses
    def dir(owner = 0, mode = 0o755)
      InteropTest::I::FileStatus.new(owner_id: owner, group_id: 0, permissions: mode, type: :directory)
    end

    def file(owner = 0, mode = 0o644)
      InteropTest::I::FileStatus.new(owner_id: owner, group_id: 0, permissions: mode, type: :regular_file)
    end

    def link(owner = 0)
      InteropTest::I::FileStatus.new(owner_id: owner, group_id: 0, permissions: 0o777, type: :symbolic_link)
    end
  end
  extend Statuses

  def self.included(base) = base.extend(Statuses)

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
        "/" => LinuxLoaderTestCase.dir, "/usr" => LinuxLoaderTestCase.dir, "/usr/lib" => LinuxLoaderTestCase.dir,
        "/usr/lib/x86_64-linux-gnu" => LinuxLoaderTestCase.dir, "/lib64" => LinuxLoaderTestCase.link,
        "/usr/lib64" => LinuxLoaderTestCase.dir, LIBRARY => LinuxLoaderTestCase.file,
        "/usr/lib64/ld-linux-x86-64.so.2" => LinuxLoaderTestCase.file,
        "/usr/lib/x86_64-linux-gnu/libc.so.6" => LinuxLoaderTestCase.file,
        "/usr/lib/x86_64-linux-gnu/libtss2-esys.so.0" => LinuxLoaderTestCase.file,
        "/var" => LinuxLoaderTestCase.dir, "/var/lib" => LinuxLoaderTestCase.dir,
        "/var/lib/dpkg" => LinuxLoaderTestCase.dir, "/var/lib/dpkg/status" => LinuxLoaderTestCase.file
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
      raise data if data.is_a?(Exception)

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
end
