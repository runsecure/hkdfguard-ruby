# frozen_string_literal: true

module HkdfGuard
  module CryptoProvider
    module Managed
      # Seals into, and opens from, the value form with a session. The sealed message is ciphertext,
      # not secret, so it lives in ordinary Strings.
      module AeadValueCodec
        module_function

        # The value of plaintext (a binary String the caller wipes) under aad, or nil when the
        # session is closed.
        def seal(session, plaintext, aad)
          sealed = session.seal(plaintext, aad)
          sealed && Abstractions::AeadValue.encode(sealed)
        end

        # The plaintext in value as a new SecretBuffer, or nil when the session is closed. Raises
        # ArgumentError when value isn't canonical.
        def open(session, value, aad)
          sealed = Abstractions::AeadValue.decode(value)
          raise ArgumentError, "Value malformed." if sealed.nil?

          session.open(sealed, aad)
        end
      end
    end
  end
end
