# frozen_string_literal: true

module HkdfGuard
  module Native
    # A ProtectedReadOnlyCache over protected-secret files - passwords written by `hkdfguard protect`,
    # each wrapped under a service's KEK and bound to its secret name - for a certificate's password,
    # say (spec §10). Only the native library reads the files, with its ownership, permission and key
    # file root checks.
    #
    # Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
    # comes from the keychain, and on Windows from the certificate store; neither needs a password, so
    # those libraries don't protect secrets and this class can't be made there.
    #
    #   printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
    #       -sid tls-pfx-password --secret-stdin \
    #       -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
    #
    # Nothing is cached: every lookup reads the file and unwraps the secret again, so a password
    # protected again is picked up at the next load. Names are compared ignoring ASCII case, as every
    # ProtectedReadOnlyCache compares them; the native library binds the exact lowercase name, which is
    # the one given here. A name not in the map is reported missing: nil.
    class NativeSecretSource
      include Abstractions::ProtectedReadOnlyCache

      SECRET_NAME = /\A[a-z0-9._-]{1,#{Interop::HkdfGuardNative::SECRET_NAME_MAX_LENGTH}}\z/

      # Whether name is a secret name the native library accepts: 1 to 64 lowercase ASCII letters,
      # digits, '.', '_' and '-'. Uppercase is refused, not folded, because the library binds the exact
      # name into the secret's wrapping key.
      def self.valid_secret_name?(name) = name.is_a?(String) && SECRET_NAME.match?(name)

      # Why a library without the secrets group can't be used: on Linux, an old or broken install;
      # elsewhere, protected secrets don't exist, and the certificate belongs in the OS store.
      def self.no_secrets_message(linux)
        if linux
          "The installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, " \
            "or broken. Install hkdfguard 0.9.4 or later."
        else
          "Protected-secret files are Linux only. On macOS and Windows, keep the key's password as a protected " \
            "value (in ProtectedConfiguration or a secrets file), or read the keychain or certificate store " \
            "through CertificateOptionsLoader's store_reader."
        end
      end

      # Tests only: a source over another native library (a fake), on another platform.
      def self.with_native(native, service_name, protected_secret_files, platform: Interop::Platform.current)
        source = allocate
        source.send(:setup, native, service_name, protected_secret_files, platform)
        source
      end
      private_class_method :with_native

      # service_name: the service whose KEK protected the secrets. protected_secret_files: each
      # secret's name, as given to `hkdfguard protect -sid`, and the fully qualified path of the file
      # it wrote; copied, so a later change to it isn't seen. Raises ArgumentError for a bad service
      # name, secret name or path, and PlatformNotSupportedError off Linux or when the library can't
      # unwrap secrets.
      def initialize(service_name, protected_secret_files)
        setup(Interop::HkdfGuardNative, service_name, protected_secret_files, Interop::Platform.current)
      end

      # The secret's bytes as they were protected, as a new SecretBuffer the caller closes; nil for a
      # name not in the map. Raises FileNotFoundError, UnauthorizedAccessError (unreadable, untrusted,
      # or outside the policy's key file roots) or InvalidDataError for the file, and
      # CryptographicError for the wrong service or secret name, an altered file, or any other refusal.
      def decrypt_bytes(name) = reveal(name)

      # The secret decoded as strict UTF-8, a String the caller should wipe; nil for a name not in the
      # map. Raises ArgumentError when the secret isn't UTF-8 text, and as decrypt_bytes does.
      def decrypt(name)
        secret = reveal(name)
        return nil if secret.nil?

        begin
          text = secret.read.force_encoding(Encoding::UTF_8)
          return text if text.valid_encoding?

          ArrayUtility.zero_memory(text)
          raise ArgumentError, "The secret isn't UTF-8 text; read it as bytes."
        ensure
          secret.close
        end
      end

      # For a known name, the longest secret the library protects (256 bytes); nil otherwise. The file
      # isn't read.
      def max_decrypted_length(name)
        raise ArgumentError, "name is required." if name.nil?

        @files.key?(fold(name)) ? Interop::HkdfGuardNative::SECRET_MAX_LENGTH : nil
      end

      private

      def setup(native, service_name, protected_secret_files, platform)
        Abstractions::ServiceNames.validate!(service_name)
        raise ArgumentError, "protected_secret_files is required." if protected_secret_files.nil?

        @files = protected_secret_files.to_h do |name, path|
          [validate_name(name), validate_path(name, path, platform)]
        end.freeze
        unless Interop::NativeCapabilities.has?(native.capabilities, Interop::NativeCapabilities::SECRETS)
          raise PlatformNotSupportedError, self.class.no_secrets_message(platform == :linux)
        end

        @native = native
        @service_name = service_name
      end

      def validate_name(name)
        return name if self.class.valid_secret_name?(name)

        raise ArgumentError,
              "'#{name}' isn't a secret name: 1 to #{Interop::HkdfGuardNative::SECRET_NAME_MAX_LENGTH} lowercase " \
              "ASCII letters, digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid."
      end

      def validate_path(name, path, platform)
        if path.is_a?(String) && !path.empty? && !path.include?("\0") &&
           NativeCryptoProviderFactory.fully_qualified?(path, platform)
          return path.dup.freeze
        end

        raise ArgumentError, "The protected-secret file for '#{name}' must be a fully qualified path, not '#{path}'."
      end

      def fold(name) = name.downcase(:ascii)

      # The secret as a SecretBuffer. The wrapped payload is ciphertext, not the secret; the secret
      # goes only into memory the binding allocated, which the caller closes.
      def reveal(name)
        raise ArgumentError, "name is required." if name.nil?

        # The exact name the secret was protected under: the map's key, lowercase.
        secret_name = fold(name)
        path = @files[secret_name]
        return nil if path.nil?

        identity = NativeKeyIdentity.for_secret(@service_name, path, secret_name)
        wrapped = @native.open_secret_file(path)
        raise NativeErrors.map_secret(wrapped.status, identity, @native) unless wrapped.ok?
        if wrapped.output.empty?
          raise CryptographicError,
                "#{identity}: the native library reported a payload of 0 bytes."
        end

        secret = @native.unwrap_secret(@service_name, secret_name, wrapped.output)
        raise NativeErrors.map_secret(secret.status, identity, @native) unless secret.ok?
        return secret.output if secret.output.bytesize.positive?

        secret.output.close
        raise CryptographicError, "#{identity}: the native library reported a secret of 0 bytes."
      end
    end
  end
end
