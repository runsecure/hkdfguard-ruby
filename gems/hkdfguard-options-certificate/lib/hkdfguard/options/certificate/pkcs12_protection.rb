# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # Whether a PKCS#12 file protects what it holds. OpenSSL opens a file without a MAC whose key bag
      # isn't encrypted with any password at all, so a file can sit on disk with a plaintext key while
      # configuration names a password for it. This reads the file's structure (RFC 7292), never its
      # encrypted contents:
      #
      #   PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
      #   authSafe holds a SEQUENCE OF ContentInfo, each data (SafeContents in the clear) or
      #   encryptedData; SafeContents is a SEQUENCE OF SafeBag { bagId, [0] bagValue, attributes }.
      #
      # A file is protected when it has a MAC and no key bag in the clear: a key is either a
      # pkcs8ShroudedKeyBag or inside encryptedData. A file without a MAC that can't hold a key (its
      # contents all in the clear, and only certificate and CRL bags) has nothing to protect.
      #
      # The check reads the bytes before OpenSSL opens them, so a file whose structure it can't read
      # gets UNCHECKABLE: the caller refuses it only if OpenSSL then finds a key in it.
      module Pkcs12Protection
        DATA = "1.2.840.113549.1.7.1"
        KEY_BAG = "1.2.840.113549.1.12.10.1.1"
        SAFE_CONTENTS_BAG = "1.2.840.113549.1.12.10.1.6"
        # Bags that never hold a key: certBag and crlBag.
        KEYLESS_BAGS = %w[1.2.840.113549.1.12.10.1.3 1.2.840.113549.1.12.10.1.4].freeze
        UNCHECKABLE = "isn't a PKCS#12 structure this can check"

        module_function

        # Why der doesn't protect its key, as the end of a sentence; nil when it does, or holds none.
        def problem(der)
          pfx = OpenSSL::ASN1.decode(der).value
          content_infos = OpenSSL::ASN1.decode(explicit_octets(pfx[1])).value
          clear = content_infos.filter_map { |info| OpenSSL::ASN1.decode(explicit_octets(info)) if clear?(info) }
          if pfx.length < 3
            keyless = clear.size == content_infos.size && clear.none? { |contents| any_bag?(contents) }
            return keyless ? nil : "has no MAC, so its password protects nothing"
          end
          return nil unless clear.any? { |contents| plain_key?(contents) }

          "holds its private key unencrypted"
        rescue OpenSSL::ASN1::ASN1Error, NoMethodError, TypeError
          UNCHECKABLE
        end

        # Whether content_info is data (SafeContents in the clear), not encryptedData or enveloped.
        def clear?(content_info) = content_info.value[0].oid == DATA

        # Whether safe_contents holds a key bag in the clear, here or in a nested SafeContents bag.
        def plain_key?(safe_contents) = any_bag?(safe_contents) { |oid| oid == KEY_BAG }

        # Whether safe_contents holds, here or nested, a bag whose type the block accepts; with no
        # block, a bag that may hold a key: any but a certificate or CRL.
        def any_bag?(safe_contents, &accepts)
          accepts ||= ->(oid) { !KEYLESS_BAGS.include?(oid) }
          safe_contents.value.any? do |bag|
            oid = bag.value[0].oid
            oid == SAFE_CONTENTS_BAG ? any_bag?(bag.value[1].value[0], &accepts) : accepts.call(oid)
          end
        end

        # The OCTET STRING a data ContentInfo carries in its [0] EXPLICIT content.
        def explicit_octets(content_info) = content_info.value[1].value[0].value
      end
      private_constant :Pkcs12Protection
    end
  end
end
