# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # The keys each AEAD uses, from a DEK (native spec §3.2). AES-256-GCM uses the DEK itself;
      # ChaCha20-Poly1305 uses K_chacha, derived here.
      module AeadKeys
        KEY_LENGTH = 32
        # SP 800-108 counter-mode input for one 32-byte block: [1]_32 ‖ label ‖ 0x00 ‖ context ‖ [256]_32.
        CHACHA20_POLY1305_KDF_INPUT = "\x00\x00\x00\x01hkdfguard-aead-v1\x00\x02\x00\x00\x01\x00".b.freeze

        module_function

        # K_chacha = SP 800-108 HMAC-SHA256 counter-mode KDF of the DEK, label "hkdfguard-aead-v1",
        # context 0x02, 32 bytes: one HMAC over the 27-byte input. dek is a binary String of 32
        # bytes, left as it is; the result is a binary String the caller wipes.
        def derive_chacha20_poly1305_key(dek)
          raise ArgumentError, "The DEK must be exactly #{KEY_LENGTH} bytes." unless dek.bytesize == KEY_LENGTH

          OpenSSL::HMAC.digest("SHA256", dek, CHACHA20_POLY1305_KDF_INPUT)
        end
      end
    end
  end
end
