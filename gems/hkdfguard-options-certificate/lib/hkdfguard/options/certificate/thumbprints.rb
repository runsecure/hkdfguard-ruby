# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # Certificate thumbprints, as configuration writes them and as certificates have them.
      module Thumbprints
        # A SHA-256 thumbprint copied with a separator between every byte is 64 + 63 characters; this
        # leaves room for spaces and direction marks besides. A longer value isn't a thumbprint.
        MAX_LENGTH = 256
        # What a thumbprint copied from a certificate viewer may hold besides its digits: separators,
        # and the direction marks and byte-order mark Windows' viewer copies with it.
        IGNORED = [" ", "\t", ":", "-", "\u200E", "\u200F", "\uFEFF"].freeze

        module_function

        # thumbprint as 40 (SHA-1) or 64 (SHA-256) upper-case hex digits, without separators; nil when
        # it isn't one.
        def normalize(thumbprint)
          return nil unless thumbprint.is_a?(String) && thumbprint.valid_encoding? && thumbprint.length <= MAX_LENGTH

          hex = thumbprint.each_char.reject { |c| IGNORED.include?(c) }.join
          return nil unless hex.match?(/\A\h*\z/) && [40, 64].include?(hex.length)

          hex.upcase
        end

        # Whether certificate has the thumbprint normalized: its SHA-1 or SHA-256, by length.
        def matches?(certificate, normalized)
          of(certificate, normalized.length == 40 ? "SHA1" : "SHA256").casecmp?(normalized)
        end

        # certificate's thumbprint: the digest of its DER, as upper-case hex.
        def of(certificate, digest = "SHA1") = OpenSSL::Digest.hexdigest(digest, certificate.to_der).upcase
      end
    end
  end
end
