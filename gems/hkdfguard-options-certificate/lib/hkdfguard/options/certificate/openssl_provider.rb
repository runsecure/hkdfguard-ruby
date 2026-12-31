# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # OpenSSL 3 providers, for keys the process never holds. OpenSSL::PKey.read decodes through every
      # loaded provider's decoders: a "TSS2 PRIVATE KEY" through tpm2-openssl's, a "PKCS#11 PROVIDER
      # URI" through pkcs11-provider's - and the key it gives is the provider's, so every signature is
      # the TPM's or the token's.
      module OpenSslProvider
        PKCS11_URI_LABEL = "PKCS#11 PROVIDER URI"
        PKCS11_URI_DESCRIPTION = "PKCS#11 Provider URI v1.0"
        PACKAGES = { "tpm2" => "tpm2-openssl", "pkcs11" => "pkcs11-provider" }.freeze

        @lock = Mutex.new
        # Never unloaded: keys and contexts made through a provider keep using it.
        @loaded = {}

        class << self
          # Loads provider into OpenSSL's default library context, if it isn't loaded: "default" first
          # when it isn't yet, since loading any provider explicitly would otherwise stop it loading on
          # its own. Raises PlatformNotSupportedError when this Ruby's OpenSSL has no providers, and
          # CryptographicError when the provider can't be loaded.
          def ensure_loaded(provider)
            unless supported?
              raise PlatformNotSupportedError,
                    "OpenSSL providers need OpenSSL 3 and openssl gem 3.2 or later; this Ruby has " \
                    "#{OpenSSL::OPENSSL_LIBRARY_VERSION} and openssl gem #{OpenSSL::VERSION}."
            end

            @lock.synchronize do
              ["default", provider].uniq.each { |name| load(name, provider) }
            end
          end

          # Whether this Ruby's OpenSSL can load providers.
          def supported? = OpenSSL::OPENSSL_VERSION_NUMBER >= 0x30000000 && OpenSSL.const_defined?(:Provider)

          # A "pkcs11:" URI as pkcs11-provider's decoder takes it from a key file: a PKCS#11 PROVIDER URI
          # PEM, SEQUENCE { desc VisibleString, uri UTF8String }. The URI names the key; it holds no
          # secret: the validator refuses one that carries a pin-value.
          def pkcs11_uri_pem(uri)
            der = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ISO64String.new(PKCS11_URI_DESCRIPTION),
                                               OpenSSL::ASN1::UTF8String.new(uri.b)]).to_der
            "-----BEGIN #{PKCS11_URI_LABEL}-----\n#{[der].pack('m')}-----END #{PKCS11_URI_LABEL}-----\n"
          end

          # key, a key a provider decoded, made usable as a private key. The openssl gem checks a key is
          # private before signing with it, through the key type's own #private?, which for EC and RSA
          # copies the key out into a legacy EC_KEY or RSA: a provider key can't be copied out, so the
          # check raises. The key is a private key - its provider decoded it from a private key's file
          # or URI - so this key's own #private? says so; the loader then proves it by signing with it.
          # Returns key.
          def usable(key)
            key.define_singleton_method(:private?) { true }
            key
          end

          private

          def load(name, provider)
            return if @loaded.key?(name)
            return if name == "default" && OpenSSL::Provider.provider_names.include?(name)

            @loaded[name] = OpenSSL::Provider.load(name)
          rescue OpenSSL::Provider::ProviderError => e
            raise CryptographicError,
                  "The OpenSSL provider '#{name}' can't be loaded: #{e.message}. Is it installed (for #{provider}: " \
                  "the #{PACKAGES.fetch(provider, provider)} package)?"
          end
        end
      end
    end
  end
end
