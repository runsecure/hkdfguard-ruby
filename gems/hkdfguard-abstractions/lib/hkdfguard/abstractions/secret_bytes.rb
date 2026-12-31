# frozen_string_literal: true

require "fiddle"

module HkdfGuard
  # Wiping secret bytes held in Ruby Strings. This reduces exposure; it can't guarantee it. A String
  # that shared its bytes with another (a dup, a substring) gets a private copy before it is wiped,
  # and the shared bytes stay with the other String. Encoding conversions, interpolation and the
  # interpreter itself make copies this never sees. A frozen String can't be wiped at all.
  module ArrayUtility
    module_function

    # Overwrites every byte of string with zero, in place, keeping its length. Does nothing to a
    # frozen or empty String (there is nothing it may change). Returns string.
    #
    # A String may share its buffer with others (a dup, .b, a substring running to its end, or what
    # JSON.parse keeps while it reads). setbyte gives string a buffer of its own before the zeroing, so
    # by default only string's own bytes are wiped and the shared buffer is left as it was.
    #
    # shared: true also zeroes the shared buffer, first, through string's view of it - for a String
    # the library built itself, whose sharers can only be the library's own copies. Never for a
    # caller's String: its buffer may be shared with a frozen literal, which would be zeroed with it.
    def zero_memory(string, shared: false)
      return string if string.nil? || string.frozen? || string.empty?

      size = string.bytesize
      Fiddle::Pointer.to_ptr(string)[0, size] = "\0" * size if shared
      string.setbyte(0, 0)
      Fiddle::Pointer.to_ptr(string)[0, size] = "\0" * size
      string.force_encoding(string.encoding) # forget the cached character range
    end

    # True when bytes is empty or every byte is zero. Time depends only on the length.
    def null_or_empty?(bytes)
      bytes.each_byte.reduce(0) { |accumulator, byte| accumulator | byte }.zero?
    end
  end

  # Secret bytes in memory Ruby's garbage collector never moves or copies (malloc'd, outside the Ruby
  # heap): long-lived key material, a native ephemeral key's payload, the pipeline's DEK. Zeroed by
  # #wipe and #close, and by the finalizer if neither ran. Never shows its contents in #inspect or #to_s.
  #
  # A buffer has one owner: dup and clone raise, since a copy would share the memory and free it
  # under the original. #read, #write, #truncate, #wipe and #close hold a per-buffer lock, so a close
  # on one thread never frees the memory another is reading or writing. #pointer, for a native call,
  # is the caller's to serialise. Marshal refuses it (Unmarshallable).
  class SecretBuffer
    include Unmarshallable

    # The bytes in use, and the bytes allocated: a native call writes into the whole capacity, and
    # #truncate then shrinks the buffer to what it wrote.
    attr_reader :bytesize, :capacity

    # Zeroes and frees the memory of a buffer that was never closed.
    class Release
      def initialize(pointer, size)
        @pointer = pointer
        @size = size
      end

      def call(*)
        return if @pointer.nil?

        @pointer[0, @size] = "\0" * @size if @size.positive?
        Fiddle.free(@pointer.to_i)
        @pointer = nil
      end
    end
    private_constant :Release

    # A zeroed buffer of size bytes.
    def initialize(size)
      unless size.is_a?(Integer) && size >= 0
        raise ArgumentError,
              "A secret buffer's size must be a non-negative Integer."
      end

      @bytesize = @capacity = size
      @lock = Mutex.new
      @pointer = Fiddle::Pointer.malloc([size, 1].max)
      @pointer[0, size] = "\0" * size if size.positive?
      @release = Release.new(@pointer, size)
      ObjectSpace.define_finalizer(self, @release)
    end

    # A buffer holding a copy of string's bytes. Wipes string unless keep_source is set.
    def self.from(string, keep_source: false)
      buffer = new(string.bytesize)
      buffer.write(string)
      buffer
    ensure
      ArrayUtility.zero_memory(string) unless keep_source
    end

    # size random bytes from the system's cryptographic generator.
    def self.random(size)
      buffer = new(size)
      bytes = Random.urandom(size)
      buffer.write(bytes)
      buffer
    ensure
      ArrayUtility.zero_memory(bytes)
    end

    COPY_REFUSED = "A SecretBuffer can't be copied: it has one owner, and a copy would share its memory. " \
                   "Use SecretBuffer.from(buffer.read) for a second buffer of the same bytes."
    private_constant :COPY_REFUSED

    # dup and clone: refused (see the class comment), before Ruby allocates a copy.
    def dup = raise(TypeError, COPY_REFUSED)
    def clone(freeze: nil) = raise(TypeError, COPY_REFUSED) # rubocop:disable Lint/UnusedMethodArgument

    # Reached only by Kernel's own dup or clone, bound past the two above. Ruby has already copied the
    # instance variables and the finalizer onto the copy, so detach both before refusing: otherwise
    # collecting the half-made copy would free the original's memory under it.
    def initialize_copy(_source)
      ObjectSpace.undefine_finalizer(self)
      @pointer = @release = @lock = nil
      raise TypeError, COPY_REFUSED
    end

    def closed? = @pointer.nil?

    # The memory, for a native call. Raises once closed.
    def pointer
      raise ObjectDisposedError, "The secret buffer has been closed." if closed?

      @pointer
    end

    # Copies string's bytes in at offset, whatever its encoding, making no copy of its own. from and
    # length pick a range of string: it is copied straight from string's memory, never through a
    # substring (which could share string's buffer and outlive a wipe).
    def write(string, offset = 0, from: 0, length: string.bytesize - from)
      @lock.synchronize do
        if from.negative? || length.negative? || from + length > string.bytesize
          raise ArgumentError, "The range is outside the string."
        end
        raise ArgumentError, "The bytes don't fit the buffer." if offset.negative? || offset + length > bytesize

        pointer[offset, length] = Fiddle::Pointer.to_ptr(string) + from if length.positive?
      end
      self
    end

    # A copy of length bytes from offset, as a binary String the caller must wipe
    # (ArrayUtility.zero_memory). Prefer #with_bytes.
    def read(offset = 0, length = bytesize - offset)
      @lock.synchronize do
        raise ArgumentError, "The range is outside the buffer." if offset.negative? || length.negative? ||
                                                                   offset + length > bytesize

        return String.new(encoding: Encoding::BINARY) if length.zero?

        pointer[offset, length].force_encoding(Encoding::BINARY)
      end
    end

    # Yields a temporary copy of the bytes, and wipes it when the block returns or raises.
    def with_bytes(offset = 0, length = bytesize - offset)
      copy = read(offset, length)
      yield copy
    ensure
      ArrayUtility.zero_memory(copy)
    end

    # True when every byte is zero. Time depends only on the length.
    def zero?
      with_bytes { |bytes| ArrayUtility.null_or_empty?(bytes) }
    end

    # Shrinks the bytes in use to size, zeroing those past it.
    def truncate(size)
      @lock.synchronize do
        raise ArgumentError, "A secret buffer can only shrink." unless size.is_a?(Integer) && size.between?(0, bytesize)

        pointer[size, bytesize - size] = "\0" * (bytesize - size) if size < bytesize
        @bytesize = size
      end
      self
    end

    # Zeroes every allocated byte, keeping the buffer.
    def wipe
      @lock.synchronize { pointer[0, capacity] = "\0" * capacity if capacity.positive? }
      self
    end

    # Zeroes and frees the memory. Safe to call more than once.
    def close
      @lock.synchronize do
        return if closed?

        @pointer = nil
        @release.call
      end
      ObjectSpace.undefine_finalizer(self)
      nil
    end

    def inspect = "#<#{self.class.name} #{bytesize} bytes#{' closed' if closed?}>"
    alias to_s inspect
  end
end
