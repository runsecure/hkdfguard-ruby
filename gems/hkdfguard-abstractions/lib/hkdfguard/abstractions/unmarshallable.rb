# frozen_string_literal: true

module HkdfGuard
  # Refuses Marshal for an object that holds secret material (a key, a buffer of secret bytes): a
  # dump would write the secret, in the clear, wherever it goes - a cache, a session, a job payload.
  # Included by SecretBuffer, every Abstractions::CryptoProvider and the certificate loader's
  # LoadedCertificate.
  module Unmarshallable
    def marshal_dump = raise(TypeError, "#{self.class.name} holds secret material and can't be marshalled.")
  end
end
