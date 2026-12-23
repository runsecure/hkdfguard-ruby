# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/heap_scan"

class ArrayUtilityTest < Minitest::Test
  def test_zero_memory_wipes_in_place_keeping_length_and_encoding
    secret = +"s3cret-value"
    result = HkdfGuard::ArrayUtility.zero_memory(secret)

    assert_same secret, result
    assert_equal "\0" * 12, secret
    assert_equal Encoding::UTF_8, secret.encoding
  end

  def test_zero_memory_wipes_only_its_string_when_bytes_are_shared
    original = +("x" * 100)
    copy = original.dup
    HkdfGuard::ArrayUtility.zero_memory(copy)

    assert_equal "x" * 100, original
    assert_equal "\0" * 100, copy
  end

  def test_zero_memory_shared_also_zeroes_the_buffer_it_shares
    original = +("x" * 1_000)
    copy = original.dup
    HkdfGuard::ArrayUtility.zero_memory(copy, shared: true)

    assert_equal "\0" * 1_000, copy
    assert_equal "\0" * 1_000, original, "the sharer sees the zeroed buffer"
  end

  # What shared: true is for: JSON.parse leaves the String it read sharing its buffer with a hidden
  # copy, which the default wipe can't reach.
  def test_zero_memory_shared_leaves_no_copy_after_json_parse
    { false => 1, true => 0 }.each do |shared, expected|
      secret = HkdfGuardTest::HeapScan.secret
      left = HkdfGuardTest::HeapScan.copies_left(secret) do
        body = +'{"value":"' << secret << %(","id":"#{'x' * 1_000}"})
        HkdfGuard::ArrayUtility.zero_memory(secret)
        JSON.parse(body)["value"].then { |value| HkdfGuard::ArrayUtility.zero_memory(value) }
        HkdfGuard::ArrayUtility.zero_memory(body, shared: shared)
      end

      assert_equal expected, left, "copies left with shared: #{shared}"
    end
  end

  def test_zero_memory_leaves_nil_frozen_and_empty_strings
    assert_nil HkdfGuard::ArrayUtility.zero_memory(nil)
    assert_equal "abc", HkdfGuard::ArrayUtility.zero_memory("abc")
    assert_equal "", HkdfGuard::ArrayUtility.zero_memory(+"")
  end

  def test_null_or_empty
    assert HkdfGuard::ArrayUtility.null_or_empty?("".b)
    assert HkdfGuard::ArrayUtility.null_or_empty?("\0\0".b)
    refute HkdfGuard::ArrayUtility.null_or_empty?("\0\1".b)
  end
end

class SecretBufferTest < Minitest::Test
  def test_a_buffer_cant_be_copied
    buffer = HkdfGuard::SecretBuffer.from(+"secret")
    %i[dup clone].each do |copy|
      error = assert_raises(TypeError) { buffer.public_send(copy) }

      assert_match(/\AA SecretBuffer can't be copied: it has one owner/, error.message)
    end
    assert_equal "secret", buffer.read
  ensure
    buffer&.close
  end

  # L36 and decision 9: Marshal would write the bytes out wherever the dump goes.
  def test_a_buffer_refuses_marshal
    buffer = HkdfGuard::SecretBuffer.from(+"secret")

    error = assert_raises(TypeError) { Marshal.dump(buffer) }
    assert_equal "HkdfGuard::SecretBuffer holds secret material and can't be marshalled.", error.message
  ensure
    buffer&.close
  end

  # L1 (second review): Ruby copies the instance variables and the finalizer before initialize_copy
  # runs, so a refused copy that kept them freed the original's memory when it was collected.
  def test_a_refused_copy_leaves_the_original_its_memory
    buffer = HkdfGuard::SecretBuffer.from(+("s" * 64))
    attempt_copies(buffer, :dup)
    attempt_copies(buffer, :clone)
    attempt_copies(buffer, :kernel_dup)
    attempt_copies(buffer, :kernel_clone)
    3.times { GC.start(full_mark: true, immediate_sweep: true) }

    assert_equal "s" * 64, buffer.read
    refute_predicate buffer, :closed?
  ensure
    buffer&.close
  end

  def test_kernel_dup_bound_past_the_override_is_refused_too
    buffer = HkdfGuard::SecretBuffer.from(+"secret")
    %i[dup clone].each do |copy|
      error = assert_raises(TypeError) { Kernel.instance_method(copy).bind_call(buffer) }

      assert_match(/\AA SecretBuffer can't be copied/, error.message)
    end
    assert_equal "secret", buffer.read
  ensure
    buffer&.close
  end

  def test_close_waits_for_a_read_in_progress
    buffer = HkdfGuard::SecretBuffer.from(+"secret")
    inside = Queue.new
    release = Queue.new
    raw = buffer.pointer
    buffer.define_singleton_method(:pointer) do
      inside << true
      release.pop
      raw
    end
    reader = Thread.new { buffer.read }
    inside.pop
    closer = Thread.new { buffer.close }

    refute closer.join(0.2), "close went ahead while a read held the buffer"
    release << true

    assert_equal "secret", reader.value
    closer.join

    assert_predicate buffer, :closed?
  end

  def test_new_is_zeroed_and_rejects_bad_sizes
    buffer = HkdfGuard::SecretBuffer.new(8)

    assert_equal "\0" * 8, buffer.read
    assert_predicate buffer, :zero?
    assert_equal 8, buffer.capacity
    assert_raises(ArgumentError) { HkdfGuard::SecretBuffer.new(-1) }
    assert_raises(ArgumentError) { HkdfGuard::SecretBuffer.new(1.5) }
  ensure
    buffer&.close
  end

  def test_from_copies_and_wipes_its_source_unless_kept
    source = HkdfGuardTest.bytes("secret")
    buffer = HkdfGuard::SecretBuffer.from(source)

    assert_equal "secret", buffer.read
    assert_equal "\0" * 6, source
    kept = HkdfGuard::SecretBuffer.from(source = +"keep", keep_source: true)

    assert_equal "keep", source
    assert_equal "keep", kept.read
  ensure
    buffer&.close
    kept&.close
  end

  def test_random_is_not_zero
    buffer = HkdfGuard::SecretBuffer.random(32)

    assert_equal 32, buffer.bytesize
    refute_predicate buffer, :zero?
  ensure
    buffer&.close
  end

  def test_write_read_and_bounds
    buffer = HkdfGuard::SecretBuffer.new(6)
    buffer.write("abc", 3).write("xy")

    assert_equal "xy\0abc".b, buffer.read
    assert_equal "ab", buffer.read(3, 2)
    assert_equal Encoding::BINARY, buffer.read(0, 0).encoding
    assert_raises(ArgumentError) { buffer.write("toolong") }
    assert_raises(ArgumentError) { buffer.write("a", -1) }
    assert_raises(ArgumentError) { buffer.read(-1) }
    assert_raises(ArgumentError) { buffer.read(0, -1) }
    assert_raises(ArgumentError) { buffer.read(4, 5) }
    buffer.write("")
    buffer.write("0123456789", 1, from: 7)

    assert_equal "x789bc".b, buffer.write("x").read
    buffer.write("0123456789", 0, from: 2, length: 3)

    assert_equal "234\0bc".b, buffer.write("\0", 3).read
    [{ from: -1 }, { from: 11 }, { from: 2, length: -1 }, { from: 8, length: 3 }].each do |range|
      error = assert_raises(ArgumentError) { buffer.write("0123456789", 0, **range) }
      assert_equal "The range is outside the string.", error.message
    end
  ensure
    buffer&.close
  end

  def test_with_bytes_wipes_the_copy
    buffer = HkdfGuard::SecretBuffer.from(+"abc")
    seen = nil
    result = buffer.with_bytes do |bytes|
      seen = bytes
      bytes.upcase
    end

    assert_equal "ABC", result
    assert_equal "\0\0\0", seen
    assert_equal "abc", buffer.read
  ensure
    buffer&.close
  end

  def test_truncate_zeroes_the_tail
    buffer = HkdfGuard::SecretBuffer.from(+"abcdef")
    buffer.truncate(2)

    assert_equal 2, buffer.bytesize
    assert_equal 6, buffer.capacity
    assert_equal "ab\0\0\0\0".b, buffer.pointer[0, 6]
    buffer.truncate(2)
    assert_raises(ArgumentError) { buffer.truncate(3) }
    assert_raises(ArgumentError) { buffer.truncate(nil) }
  ensure
    buffer&.close
  end

  def test_wipe_and_close
    buffer = HkdfGuard::SecretBuffer.from(+"abc")
    buffer.truncate(1).wipe

    assert_equal "\0\0\0".b, buffer.pointer[0, 3]
    buffer.close
    buffer.close

    assert_predicate buffer, :closed?
    assert_raises(HkdfGuard::ObjectDisposedError) { buffer.read }
    assert_equal "#<HkdfGuard::SecretBuffer 1 bytes closed>", buffer.inspect
    HkdfGuard::SecretBuffer.new(0).wipe.close
  end

  def test_inspect_never_shows_contents
    buffer = HkdfGuard::SecretBuffer.from(+"hunter2")

    assert_equal "#<HkdfGuard::SecretBuffer 7 bytes>", buffer.to_s
  ensure
    buffer&.close
  end

  def test_the_finalizer_zeroes_and_frees_once
    pointer = Fiddle::Pointer.malloc(4)
    pointer[0, 4] = "abcd"
    release = HkdfGuard::SecretBuffer.const_get(:Release)
    release.new(pointer, 4).call.then { nil }
    empty = release.new(Fiddle::Pointer.malloc(1), 0)
    empty.call
    empty.call
  end

  private

  # Many refused copies, made in a frame that returns, so none stays on the stack for GC to keep.
  def attempt_copies(buffer, how)
    50.times do
      case how
      when :kernel_dup then Kernel.instance_method(:dup).bind_call(buffer)
      when :kernel_clone then Kernel.instance_method(:clone).bind_call(buffer)
      else buffer.public_send(how)
      end
    rescue TypeError
      nil
    end
    nil
  end
end
