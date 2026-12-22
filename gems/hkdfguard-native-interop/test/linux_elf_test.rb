# frozen_string_literal: true

require_relative "test_helper"

class LinuxElfTest < Minitest::Test
  include InteropTest

  Elf = I::Linux::Elf

  # A 64-bit little-endian ELF image: an optional interpreter, and a dynamic segment naming needed
  # libraries through a string table in one PT_LOAD segment mapped at 0x1000 + its file offset.
  class Image
    BASE = 0x1000

    attr_accessor :interpreter, :needed, :header_patch, :string_table_address, :string_size, :extra_tags, :load,
                  :dynamic_size, :rpath, :runpath

    def initialize(interpreter: "/lib64/ld-linux-x86-64.so.2", needed: ["libc.so.6", "libtss2-esys.so.0"], rpath: nil,
                   runpath: nil)
      @interpreter = interpreter
      @needed = needed
      @rpath = rpath
      @runpath = runpath
      @load = true
      @extra_tags = []
    end

    def bytes
      strings = +"\0"
      offsets = needed.map { |name| strings.size.tap { strings << name << "\0" } }
      path_tags = search_path_tags(strings)
      headers = []
      headers << :interp if interpreter
      headers << :load if load
      headers << :dynamic
      table_at = 64
      data_at = table_at + (56 * headers.size)
      interp = interpreter ? "#{interpreter}\0".b : "".b
      strings_at = data_at + interp.bytesize
      dynamic_at = strings_at + strings.bytesize
      tags = offsets.map { |o| [1, o] } + path_tags + extra_tags +
             [[5, string_table_address || (BASE + strings_at)], [10, string_size || strings.bytesize], [0, 0]]
      dynamic = tags.map { |tag, value| [tag, value].pack("q<Q<") }.join
      total = dynamic_at + dynamic.bytesize
      program = headers.map do |kind|
        case kind
        when :interp then segment(3, data_at, 0, interp.bytesize)
        when :load then segment(1, 0, BASE, total)
        else segment(2, dynamic_at, BASE + dynamic_at, dynamic_size || dynamic.bytesize)
        end
      end
      header = "\x7FELF".b + [2, 1, 1].pack("C3") + ("\0" * 9) + [3, 0xB7, 1, 0, table_at, 0, 0, 64, 56, headers.size,
                                                                  64, 0, 0].pack("v2VQ<3Vv6")
      image = header + program.join + interp + strings.b + dynamic
      header_patch&.each { |at, value| image[at, value.bytesize] = value }
      image
    end

    def segment(type, offset, address, size) = [type, 4, offset, address, address, size, size, 8].pack("V2Q<6")

    # DT_RPATH and DT_RUNPATH entries for those set, their strings appended to strings.
    def search_path_tags(strings)
      { 15 => rpath, 29 => runpath }.filter_map do |tag, path|
        path && [tag, strings.size.tap { strings << path << "\0" }]
      end
    end

    def reader
      (data = bytes) && ->(offset, count) { data.byteslice(offset, count)&.then { _1.bytesize == count ? _1 : nil } }
    end
  end

  def refused(image, message, method = :read_needed)
    error = assert_raises(HkdfGuard::SecurityCheckError) { Elf.public_send(method, "/lib/x.so", image.reader) }
    assert_equal "'/lib/x.so' is not a well-formed ELF shared object: #{message}.", error.message
  end

  def test_interpreter_and_needed
    image = Image.new

    assert_equal "/lib64/ld-linux-x86-64.so.2", Elf.read_interpreter("/x", image.reader)
    assert_equal ["libc.so.6", "libtss2-esys.so.0"], Elf.read_needed("/x", image.reader)
  end

  def test_search_paths
    image = Image.new(rpath: "/opt/a:$ORIGIN/../lib", runpath: "/opt/b")

    assert_equal({ needed: ["libc.so.6", "libtss2-esys.so.0"], rpath: "/opt/a:$ORIGIN/../lib", runpath: "/opt/b" },
                 Elf.read_dynamic("/x", image.reader))
    assert_equal({ needed: [], rpath: "/opt/a", runpath: nil },
                 Elf.read_dynamic("/x", Image.new(needed: [], rpath: "/opt/a").reader))
    assert_equal({ needed: [], rpath: nil, runpath: nil }, Elf.read_dynamic("/x", Image.new(needed: []).reader))
    bad = Image.new(needed: [], rpath: "/opt/a")
    bad.string_size = 3

    refused(bad, "a dependency name runs past its string table", :read_dynamic)
  end

  def test_a_static_file_has_no_interpreter_and_nothing_needed
    image = Image.new(interpreter: nil, needed: [])

    assert_nil Elf.read_interpreter("/x", image.reader)
    assert_empty Elf.read_needed("/x", image.reader)
  end

  def test_no_dynamic_segment_needs_nothing
    image = Image.new
    image.header_patch = { 64 + 56 + 56 => [7].pack("V") } # the dynamic header becomes PT_TLS

    assert_empty Elf.read_needed("/x", image.reader)
    assert_equal({ needed: [], rpath: nil, runpath: nil }, Elf.read_dynamic("/x", image.reader))
  end

  def test_the_dynamic_section_stops_at_dt_null
    image = Image.new(needed: [])
    image.extra_tags = [[0, 0], [1, 1]]

    assert_empty Elf.read_needed("/x", image.reader)
  end

  def test_malformed_headers
    refused(Image.new.tap { _1.header_patch = { 0 => "\x7FELG" } }, "it is not an ELF file")
    refused(Image.new.tap { _1.header_patch = { 4 => "\x01" } }, "it is not a 64-bit little-endian ELF file")
    refused(Image.new.tap { _1.header_patch = { 5 => "\x02" } }, "it is not a 64-bit little-endian ELF file")
    refused(Image.new.tap { _1.header_patch = { 54 => [32].pack("v") } }, "its program header table is malformed")
    refused(Image.new.tap { _1.header_patch = { 56 => [0].pack("v") } }, "its program header table is malformed")
    refused(Image.new.tap { _1.header_patch = { 56 => [4097].pack("v") } }, "its program header table is malformed")
    refused(Image.new.tap { _1.header_patch = { 54 => [0xFFFF].pack("v"), 56 => [4000].pack("v") } },
            "its program header table is implausibly large")
    refused(Image.new.tap { _1.header_patch = { 32 => [2**63].pack("Q<") } }, "a file offset is out of range")
    refused(Image.new.tap { _1.header_patch = { 56 => [40].pack("v") } },
            "its program headers runs past the end of the file")
    error = assert_raises(HkdfGuard::SecurityCheckError) { Elf.read_needed("/x", ->(_, _) {}) }
    assert_match(/its ELF header runs past the end of the file/, error.message)
  end

  def test_malformed_interpreters
    image = Image.new
    image.header_patch = { 64 + 32 => [0].pack("Q<") }
    refused(image, "its interpreter path is empty or implausibly long", :read_interpreter)
    image.header_patch = { 64 + 32 => [4097].pack("Q<") }
    refused(image, "its interpreter path is empty or implausibly long", :read_interpreter)
    image.header_patch = { 64 + 32 => [5].pack("Q<") }
    refused(image, "its interpreter path is not a NUL-terminated string", :read_interpreter)
    refused(Image.new(interpreter: ""), "its interpreter path is not a NUL-terminated string", :read_interpreter)
  end

  def test_malformed_dynamic_sections
    refused(Image.new.tap { _1.dynamic_size = (1 << 20) + 1 }, "its dynamic segment is implausibly large")
    refused(Image.new.tap { _1.dynamic_size = 4096 }, "its dynamic segment runs past the end of the file")
    refused(Image.new.tap { _1.load = false }, "its string table lies outside every loaded segment")
    refused(Image.new.tap { _1.string_table_address = 0x10 }, "its string table lies outside every loaded segment")
    refused(Image.new.tap { _1.string_size = (1 << 20) + 1 }, "its string table is implausibly large")
    refused(Image.new.tap { _1.string_size = 4 }, "a dependency name runs past its string table")
    refused(Image.new.tap { _1.string_size = 1 }, "a dependency name runs past its string table")
  end

  def test_a_dependency_without_a_string_table
    image = Image.new(interpreter: nil, needed: ["libc.so.6"])
    bytes = image.bytes
    # Turn DT_STRTAB (the second dynamic entry) into an unknown tag.
    at = bytes.index([5].pack("q<"))
    bytes[at, 8] = [0x6FFFFEF5].pack("q<")
    reader = ->(offset, count) { bytes.byteslice(offset, count) }

    error = assert_raises(HkdfGuard::SecurityCheckError) { Elf.read_needed("/x", reader) }
    assert_match(/it names dependencies but has no string table/, error.message)
  end
end
