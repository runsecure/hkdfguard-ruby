# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # An enumeration as configuration names it: each value a String, read from its name (ignoring
      # case and underscores, as a String or Symbol) or from .NET's number for it.
      class Enumeration
        attr_reader :values

        def initialize(numbers)
          @numbers = numbers.freeze
          @values = numbers.keys.freeze
          freeze
        end

        def include?(value) = @values.include?(value)

        # value's canonical name; value itself when it names none, for the validator to report.
        def from(value)
          case value
          when Integer then @numbers.key(value) || value
          when String, Symbol then named(value.to_s.strip)
          else value
          end
        end

        private

        def named(text)
          return @numbers.key(Integer(text, 10)) || text if text.match?(/\A[+-]?\d+\z/)

          @values.find { |name| name.casecmp?(text.delete("_")) } || text
        end
      end

      # The certificate stores of .NET's StoreLocation.
      StoreLocation = Enumeration.new("CurrentUser" => 1, "LocalMachine" => 2)
      # The certificate stores of .NET's StoreName.
      StoreName = Enumeration.new("AddressBook" => 1, "AuthRoot" => 2, "CertificateAuthority" => 3, "Disallowed" => 4,
                                  "My" => 5, "Root" => 6, "TrustedPeople" => 7, "TrustedPublisher" => 8)
      # How a certificate file is encoded.
      CertificateFileFormat = Enumeration.new("Pkcs12" => 0, "Pem" => 1)

      # A section of certificate configuration: plain data, built from keywords or read from a
      # configuration Hash with .from_h.
      class Section
        def self.attributes(names) = const_set(:ATTRIBUTES, names.freeze)

        def initialize(**attributes)
          defaults
          attributes.each do |name, value|
            raise ArgumentError, "Unknown #{self.class.name.split('::').last} option: #{name}." unless
              self.class::ATTRIBUTES.value?(name)

            public_send(:"#{name}=", value)
          end
        end

        # A section from a configuration Hash, as .NET's binder reads one: keys in .NET's PascalCase
        # ("StoreLocation") or Ruby's snake_case, as Strings or Symbols, ignoring case; booleans and
        # enumeration numbers as values or as their text. Keys it doesn't know are ignored. Raises
        # ArgumentError for a value that can't be what its key needs.
        def self.from_h(hash, path = name.split("::").last)
          raise ArgumentError, "#{path} must be a Hash." unless hash.is_a?(Hash)

          lookup = self::ATTRIBUTES.flat_map do |key, attribute|
            [[key.downcase, attribute], [attribute.to_s, attribute]]
          end
                                   .to_h
          new.tap do |section|
            hash.each do |key, value|
              attribute = lookup[key.to_s.downcase]
              if attribute
                section.public_send(:"#{attribute}=",
                                    convert(attribute, "#{path}.#{self::ATTRIBUTES.key(attribute)}", value))
              end
            end
          end
        end

        def self.convert(_attribute, _name, value) = value&.to_s

        def self.boolean(name, value)
          return value if [true, false].include?(value)
          return false if value.nil? || value == ""

          { "true" => true, "false" => false }.fetch(value.to_s.strip.downcase) do
            raise ArgumentError, "#{name} must be true or false: #{value.inspect}."
          end
        end

        def to_h = self.class::ATTRIBUTES.values.to_h { |attribute| [attribute, public_send(attribute)] }

        def ==(other) = other.class == self.class && other.to_h == to_h
        alias eql? ==

        def hash = [self.class, to_h].hash

        private

        def defaults; end
      end

      # A certificate in the Windows certificate store or the macOS keychain, found by subject (and
      # thumbprint, when CertificateOptions#thumbprint pins one).
      class CertificateStoreOptions < Section
        attributes("StoreLocation" => :store_location, "StoreName" => :store_name, "Subject" => :subject)

        # A StoreLocation name; "LocalMachine" unless set.
        attr_accessor :store_location
        # A StoreName name; "My" unless set.
        attr_accessor :store_name
        # The certificate's subject distinguished name, e.g. "CN=api.example.com, O=Contoso", compared
        # whole and ignoring case. Optional when a thumbprint is pinned.
        attr_accessor :subject

        def self.convert(attribute, name, value)
          case attribute
          when :store_location then StoreLocation.from(value)
          when :store_name then StoreName.from(value)
          else super
          end
        end

        private

        def defaults
          @store_location = "LocalMachine"
          @store_name = "My"
        end
      end

      # A certificate file whose key an OpenSSL provider holds, on Linux: a TPM's through tpm2, a
      # token's through pkcs11. The key never enters the process.
      class LinuxOpenSslProviderOptions < Section
        attributes("Provider" => :provider, "KeyUri" => :key_uri, "CertificateFile" => :certificate_file)

        # The OpenSSL provider's name; "tpm2" unless set.
        attr_accessor :provider
        # The key as the provider decodes it: the absolute path of a key file (a TSS2 PRIVATE KEY PEM
        # for tpm2), or a "pkcs11:" URI.
        attr_accessor :key_uri
        # The absolute path of the certificate (PEM or DER), with any chain after it.
        attr_accessor :certificate_file

        private

        def defaults = @provider = "tpm2"
      end

      # A certificate, and its key, in files.
      class CertificateFileOptions < Section
        attributes("Path" => :path, "Format" => :format, "KeyPath" => :key_path,
                   "PasswordSecretName" => :password_secret_name,
                   "AllowUnprotectedPrivateKey" => :allow_unprotected_private_key)

        # The certificate file's absolute path: a PKCS#12 file with its key, or a PEM certificate.
        attr_accessor :path
        # A CertificateFileFormat name; "Pkcs12" unless set.
        attr_accessor :format
        # The PEM private key file's absolute path; required for Pem when a key is.
        attr_accessor :key_path
        # The name of the secret, in the loader's password source, holding the key's password.
        attr_accessor :password_secret_name
        # True accepts a private key file without a password: for development only. It has no effect when
        # password_secret_name names one: the file must then be protected by it.
        attr_accessor :allow_unprotected_private_key

        def self.convert(attribute, name, value)
          case attribute
          when :format then CertificateFileFormat.from(value)
          when :allow_unprotected_private_key then boolean(name, value)
          else super
          end
        end

        private

        def defaults
          @format = "Pkcs12"
          @allow_unprotected_private_key = false
        end
      end

      # Where a certificate comes from: exactly one of windows, macos, linux or file, and optionally the
      # thumbprint it must have.
      class CertificateOptions < Section
        attributes("Windows" => :windows, "MacOS" => :macos, "Linux" => :linux, "File" => :file,
                   "RequirePrivateKey" => :require_private_key, "Thumbprint" => :thumbprint)

        # A CertificateStoreOptions: the Windows certificate store.
        attr_accessor :windows
        # A CertificateStoreOptions: the macOS keychain.
        attr_accessor :macos
        # A LinuxOpenSslProviderOptions.
        attr_accessor :linux
        # A CertificateFileOptions.
        attr_accessor :file
        # Whether the certificate must come with its private key, as a server's must; true unless set.
        attr_accessor :require_private_key
        # The SHA-1 (40 hex digits) or SHA-256 (64) thumbprint the certificate must have; separators
        # and case are ignored.
        attr_accessor :thumbprint

        def self.convert(attribute, name, value)
          case attribute
          when :windows, :macos then value && CertificateStoreOptions.from_h(value, name)
          when :linux then value && LinuxOpenSslProviderOptions.from_h(value, name)
          when :file then value && CertificateFileOptions.from_h(value, name)
          when :require_private_key then value.nil? || value == "" || boolean(name, value)
          else super
          end
        end

        private

        def defaults = @require_private_key = true
      end
    end
  end
end
