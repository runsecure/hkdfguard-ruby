# frozen_string_literal: true

require "objspace"
require "tempfile"

module HkdfGuardTest
  # Finds copies of a secret left in Ruby's heap, including the hidden Strings that share a buffer
  # with another (a substring, dup or .b). A test that asserts only on the String it wiped can't see
  # those: ArrayUtility.zero_memory gives a shared String its own buffer before zeroing it, and the
  # original stays with the other String until the collector frees it.
  module HeapScan
    module_function

    # A random secret no other object holds: lowercase hex, never a literal in the source. The
    # caller wipes it once it is built into the input under test.
    def secret(bytes = 12) = Random.urandom(bytes).unpack1("H*")

    # Runs the block with the collector off, so garbage still holding the secret is not freed
    # before the scan; then counts the heap's objects whose dump contains secret. The search key is
    # the secret reversed, matched against each line reversed, so the key's own line is no hit.
    # Wipe the secret in the block (or before) once it has been used.
    def copies_left(secret)
      key = secret.reverse
      GC.disable
      yield
      Tempfile.create("heap") do |file|
        ObjectSpace.dump_all(output: file)
        file.rewind
        file.each_line.count { |line| line.reverse.include?(key) }
      end
    ensure
      GC.enable
    end
  end
end
