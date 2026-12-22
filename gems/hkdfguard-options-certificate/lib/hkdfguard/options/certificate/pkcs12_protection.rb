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
      # pkcs8ShroudedKeyBag or inside encryptedData.
      module Pkcs12Protection
        DATA = "1.2.840.113549.1.7.1"
        KEY_BAG = "1.2.840.113549.1.12.10.1.1"
        SAFE_CONTENTS_BAG = "1.2.840.113549.1.12.10.1.6"

        module_function

        # Why der doesn't protect its key, as the end of a sentence; nil when it does.
        def problem(der)
          pfx = OpenSSL::ASN1.decode(der).value
          return "has no MAC, so its password protects nothing" if pfx.length < 3

          return nil unless clear_contents(pfx[1]).any? { |contents| plain_key?(contents) }

          "holds its private key unencrypted"
        rescue OpenSSL::ASN1::ASN1Error, NoMethodError, TypeError
          "isn't a PKCS#12 structure this can check"
        end

        # The SafeContents of each data ContentInfo in authSafe: those not encrypted.
        def clear_contents(auth_safe)
          OpenSSL::ASN1.decode(explicit_octets(auth_safe)).value.filter_map do |content_info|
            OpenSSL::ASN1.decode(explicit_octets(content_info)) if content_info.value[0].oid == DATA
          end
        end

        # Whether safe_contents holds a key bag in the clear, here or in a nested SafeContents bag.
        def plain_key?(safe_contents)
          safe_contents.value.any? do |bag|
            case bag.value[0].oid
            when KEY_BAG then true
            when SAFE_CONTENTS_BAG then plain_key?(bag.value[1].value[0])
            else false
            end
          end
        end

        # The OCTET STRING a data ContentInfo carries in its [0] EXPLICIT content.
        def explicit_octets(content_info) = content_info.value[1].value[0].value
      end
      private_constant :Pkcs12Protection
    end
  end
end
