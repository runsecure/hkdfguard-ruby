# frozen_string_literal: true

module HkdfGuard
  module Options
    # One KeyRingBuilder#with_key_file registration: a version, the path of its key file, and
    # optionally the key's algorithm ("Aes256Gcm" or "ChaCha20Poly1305" in configuration; unset takes
    # HkdfGuardOptions#algorithm).
    KeyFileOptions = Struct.new(:version, :path, :algorithm, keyword_init: true) do
      def initialize(version: 0, path: "", algorithm: nil) = super
    end
  end
end
