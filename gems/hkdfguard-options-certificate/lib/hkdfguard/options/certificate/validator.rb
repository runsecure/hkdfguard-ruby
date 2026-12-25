# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # Checks CertificateOptions before anything is read: exactly one source, and that one usable on
      # this operating system; a well-formed thumbprint; and each source's own settings.
      class CertificateOptionsValidator
        SOURCES = [[:windows, "Windows", :windows], [:macos, "MacOS", :macos], [:linux, "Linux", :linux],
                   [:file, "File", nil]].freeze
        # OpenSSL's own providers: they hold no key, and read one from any file in the clear.
        SOFTWARE_PROVIDERS = %w[default base legacy fips null].freeze
        PLATFORM_NAMES = { windows: "Windows", macos: "macOS", linux: "Linux" }.freeze

        attr_reader :platform

        # platform: the operating system the options are for (Certificate.platform's values); this one
        # unless given.
        def initialize(platform: Certificate.platform)
          @platform = platform
        end

        # Every rule options breaks, as messages; empty when it breaks none.
        def validate(options)
          raise ArgumentError, "options must be CertificateOptions." unless options.is_a?(CertificateOptions)

          failures = []
          validate_sources(options, failures)
          pinned = !options.thumbprint.nil?
          if pinned && Thumbprints.normalize(options.thumbprint).nil?
            failures << "Thumbprint must be a certificate's SHA-1 (40 hex digits) or SHA-256 (64 hex digits) " \
                        "thumbprint, not '#{options.thumbprint}'."
          end
          validate_store("Windows", options.windows, pinned, failures) if options.windows
          validate_store("MacOS", options.macos, pinned, failures) if options.macos
          validate_linux(options.linux, options.require_private_key, failures) if options.linux
          validate_file(options.file, options.require_private_key, failures) if options.file
          failures
        end

        # options, when it breaks no rule. Raises Options::ValidationError listing every failure.
        def validate!(options)
          failures = validate(options)
          raise ValidationError, failures unless failures.empty?

          options
        end

        # Why a Linux key_uri can't be read through a provider's decoder, which is the only way Ruby's
        # OpenSSL opens a key; nil for one that can: a "pkcs11:" URI, or an absolute path (optionally
        # "file:"-prefixed).
        def self.provider_key_problem(key_uri)
          # Any spelling of the scheme is checked for a PIN before a message could quote the URI.
          if key_uri.strip.downcase.start_with?("pkcs11:")
            problem = pkcs11_problem(key_uri.strip[7..])
            return problem if problem || key_uri.start_with?("pkcs11:")

            return "Linux.KeyUri must begin \"pkcs11:\", in lower case with nothing before it, to be read as a " \
                   "PKCS#11 URI."
          end

          if key_uri.start_with?("handle:")
            return "Linux.KeyUri '#{key_uri}' is a persistent TPM handle, which Ruby's OpenSSL can't open: it reads " \
                   "a key only from a file, through the provider's decoder. Give the path of the key's TSS2 PRIVATE " \
                   "KEY PEM file instead (tpm2-openssl writes one with 'openssl genpkey -provider tpm2 ... -out " \
                   "key.pem')."
          end
          return nil if absolute?(key_uri.delete_prefix("file:"), :linux)

          "Linux.KeyUri must be a \"pkcs11:\" URI or the absolute path of a key file the provider decodes (a TSS2 " \
            "PRIVATE KEY PEM, for tpm2), not '#{key_uri}'."
        end

        # RFC 7512 puts pin-value in the query, but a PIN in any attribute, path or query, under any
        # percent-encoding of its name, is still in configuration.
        # attributes: the URI after its scheme.
        def self.pkcs11_problem(attributes)
          return nil unless attributes.split(/[;?&]/).any? do |attribute|
            name = attribute.partition("=").first.gsub(/%\h\h/) { |escape| escape[1..].hex.chr }
            name.strip.casecmp?("pin-value")
          end

          # The message leaves the URI out: it holds the PIN.
          "Linux.KeyUri holds the token's PIN (pin-value), which doesn't belong in configuration. Name a file only " \
            "the service can read with pin-source=file:/path/to/pin instead, or set the PIN in the provider's own " \
            "configuration."
        end
        private_class_method :pkcs11_problem

        # Whether path is fully qualified: absolute here, and on Windows with its drive (or a UNC
        # path), as .NET's Path.IsPathFullyQualified.
        def self.absolute?(path, platform = Certificate.platform)
          return path.match?(%r{\A(?:[A-Za-z]:[\\/]|[\\/]{2})}) if platform == :windows

          path.start_with?("/")
        end

        private

        def validate_sources(options, failures)
          set = SOURCES.reject { |attribute, _, _| options.public_send(attribute).nil? }
          if set.empty?
            failures << "One certificate source is required: Windows, MacOS, Linux or File."
          elsif set.length > 1
            failures << "Only one certificate source can be set, but #{set.map { |_, name, _| name }.join(', ')} are."
          end
          set.each do |_, name, platform|
            next if platform.nil? || platform == @platform

            failures << "The #{name} certificate source can only be used on #{name}; this is " \
                        "#{PLATFORM_NAMES.fetch(@platform, @platform.to_s)}."
          end
        end

        def validate_store(source, store, pinned, failures)
          unless StoreLocation.include?(store.store_location)
            failures << "#{source}.StoreLocation must be CurrentUser or LocalMachine, not #{store.store_location}."
          end
          unless StoreName.include?(store.store_name)
            failures << "#{source}.StoreName must be a store's name - My, Root, CertificateAuthority, " \
                        "TrustedPeople... - not #{store.store_name}."
          end
          return if store.subject.nil? && pinned

          if blank?(store.subject)
            failures << "#{source}.Subject is required unless Thumbprint is set: the certificate's subject " \
                        "distinguished name, e.g. \"CN=api.example.com\"."
            return
          end
          DistinguishedName.parse(store.subject)
        rescue ArgumentError
          failures << "#{source}.Subject must be a distinguished name, e.g. \"CN=api.example.com, O=Contoso\", " \
                      "not '#{store.subject}'."
        end

        def validate_linux(linux, require_private_key, failures)
          provider = linux.provider
          unless provider.is_a?(String) && provider.match?(/\A[A-Za-z0-9_-]+\z/)
            failures << "Linux.Provider must be an OpenSSL provider's name - \"tpm2\" or \"pkcs11\" - not " \
                        "'#{provider}'."
          end
          if provider.is_a?(String) && SOFTWARE_PROVIDERS.include?(provider.downcase)
            failures << "Linux.Provider '#{provider}' is one of OpenSSL's own, which holds no key and reads one from " \
                        "a file in the clear; name the provider that holds the key - \"tpm2\" or \"pkcs11\" - or use " \
                        "File for a key file."
          end
          if require_private_key
            if blank?(linux.key_uri)
              failures << "Linux.KeyUri is required: the key as the provider names it, e.g. \"pkcs11:token=...;" \
                          "object=...\" or the path of a TSS2 PRIVATE KEY file."
            elsif @platform == :linux && (problem = self.class.provider_key_problem(linux.key_uri))
              failures << problem
            elsif provider != "tpm2" && self.class.absolute?(linux.key_uri.delete_prefix("file:"), :linux)
              # A TPM key blob is wrapped by the TPM; any other provider would read whatever key file it names.
              failures << "Linux.KeyUri may be a file path only with the tpm2 provider, for a TPM key blob; other " \
                          "providers name the key with a URI (\"pkcs11:...\")."
            end
          end
          validate_path("Linux.CertificateFile", linux.certificate_file, failures)
        end

        def validate_file(file, require_private_key, failures)
          validate_path("File.Path", file.path, failures)
          if !CertificateFileFormat.include?(file.format)
            failures << "File.Format must be Pkcs12 or Pem, not #{file.format}."
          elsif file.format == "Pem" && require_private_key
            validate_path("File.KeyPath", file.key_path, failures)
          end
          if !file.password_secret_name.nil? && blank?(file.password_secret_name)
            failures << "File.PasswordSecretName can't be empty: name the secret holding the key's password, or " \
                        "leave it unset."
          elsif require_private_key && file.password_secret_name.nil? && !file.allow_unprotected_private_key
            failures << "File.PasswordSecretName is required: a private key file must be protected by a password, " \
                        "read from a protected secret. Set File.AllowUnprotectedPrivateKey to accept a plaintext " \
                        "key, for development only."
          end
        end

        def validate_path(what, path, failures)
          if blank?(path)
            failures << "#{what} is required."
          elsif !self.class.absolute?(path, @platform)
            failures << "#{what} must be an absolute path, not '#{path}'."
          end
        end

        def blank?(text) = text.nil? || text.to_s.strip.empty?
      end
    end
  end
end
