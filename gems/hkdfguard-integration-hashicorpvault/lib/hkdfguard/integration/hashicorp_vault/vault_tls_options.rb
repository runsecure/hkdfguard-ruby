# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Which certificates the client - or the HashiCorp Vault secret cache - trusts Vault's to be
      # signed by, and which it presents for the cert auth method or a Vault requiring mutual TLS. All
      # unset, OpenSSL's default trust store decides.
      #
      # Either can instead come from a password-protected PKCS#12 key store: a trust store
      # (trust_store_file) in place of the PEM CA certificates, a client key store (client_key_store_file)
      # in place of the PEM client certificate and key. A store's password is held only protected, by a
      # protector on the key ring (key_ring.create_protector(PASSWORD_PURPOSE), set as
      # password_protector): it is decrypted only while the store is read, and wiped at once. A store its
      # password doesn't protect - one with no MAC, or a private key in the clear - is refused.
      #
      # Every file named here - the CA certificate file, each file in the CA directory, the client
      # certificate and key, and both key stores - is read through TrustedFile with file_trust: refused
      # unless only administrators, and the principals file_trust names, could have written or replaced
      # it and the folders above it. Whoever can add a CA certificate can have the client trust a server
      # of theirs, and send it the Vault token. The client key and the key stores are read into
      # SecretBuffers, wiped once parsed.
      class VaultTlsOptions
        # The purpose to create the key store password protector with.
        PASSWORD_PURPOSE = "HkdfGuard.Integration.HashiCorpVault.KeyStorePassword"
        # A PEM file or PKCS#12 file this size holds far more than any certificate chain and key.
        MAX_PEM_BYTES = 1024 * 1024
        MAX_KEY_STORE_BYTES = 1024 * 1024

        CERTIFICATE_PEM = /-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/m
        private_constant :CERTIFICATE_PEM

        # server_certificate_file: a PEM file of the CA certificate(s) Vault's must chain to
        # (VAULT_CACERT); before server_certificate_pem (VAULT_CACERT_BYTES), before
        # server_certificate_directory (VAULT_CAPATH), every file in which must hold at least one.
        attr_accessor :server_certificate_file, :server_certificate_pem, :server_certificate_directory
        # Lets SSL_CERT_FILE and SSL_CERT_DIR replace OpenSSL's default CAs, when no CA is given here;
        # logged when they do. Default false: they are ignored, since whoever sets one could have the client
        # trust a server of theirs.
        attr_accessor :allow_ca_from_environment
        # The variables VaultClientOptions.from_environment took the CAs above from, for the log.
        attr_accessor :environment_ca_variables
        # The client certificate (VAULT_CLIENT_CERT) and its key (VAULT_CLIENT_KEY), each a file before PEM.
        attr_accessor :client_certificate_file, :client_certificate_pem, :client_certificate_key_file,
                      :client_certificate_key_pem
        # The name Vault's certificate must be issued to, when it isn't the address's host
        # (VAULT_TLS_SERVER_NAME). Only verification uses it: the handshake still names the host.
        attr_accessor :server_name
        # Accepts any certificate Vault presents (VAULT_SKIP_VERIFY): anyone between the client and Vault
        # can then read every token and secret. For a throwaway dev server only; logged whenever used.
        attr_accessor :insecure_skip_verify
        # A PKCS#12 trust store (its certificates without a private key) and its protected password.
        attr_accessor :trust_store_file, :trust_store_password
        # A PKCS#12 client key store, its protected password, and the SHA-1 hex thumbprint of the
        # certificate to present (nil: its one with a private key).
        attr_accessor :client_key_store_file, :client_key_store_password, :client_key_store_thumbprint
        # Decrypts the key store passwords: key_ring.create_protector(PASSWORD_PURPOSE).
        attr_accessor :password_protector
        # Who besides administrators may have written the files named here: ADMINISTRATORS_ONLY by default.
        attr_accessor :file_trust

        def initialize(**settings)
          @insecure_skip_verify = false
          @allow_ca_from_environment = false
          @environment_ca_variables = []
          @file_trust = SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY
          settings.each do |name, value|
            raise ArgumentError, "Unknown TLS setting '#{name}'." unless respond_to?(:"#{name}=")

            public_send(:"#{name}=", value)
          end
        end

        # Protects password (wiped) with password_protector, for trust_store_password or
        # client_key_store_password.
        def self.protect_password(password_protector, password)
          raise ArgumentError, "A password protector is required." if password_protector.nil?

          if Plaintext.bytesize(password).zero?
            Plaintext.wipe(password)
            raise ArgumentError, "A key store password can't be empty."
          end

          password_protector.encrypt(password)
        end

        # Whether nothing is set: OpenSSL's default trust, no client certificate.
        def empty?
          [server_certificate_file, server_certificate_directory, client_certificate_file, client_certificate_key_file,
           server_name, trust_store_file, client_key_store_file].all?(&:nil?) &&
            [server_certificate_pem, client_certificate_pem, client_certificate_key_pem].all? do |pem|
              pem.nil? || pem.empty?
            end &&
            !insecure_skip_verify
        end

        # The settings a connection is made with, read now: every file, key and key store. logger is
        # warned when certificate verification is turned off, or the CAs come from the environment. Raises
        # ArgumentError when a certificate, key or key store can't be read; a client certificate has no key
        # or a key no certificate; a key store has no password, one password_protector didn't protect, or
        # one that doesn't protect the store; or a key store is combined with the PEM it replaces.
        def settings(logger = nil)
          %i[insecure_skip_verify allow_ca_from_environment].each do |switch|
            value = public_send(switch)
            next if [true, false, nil].include?(value)

            raise ArgumentError, "#{switch} must be true or false, not a #{value.class}."
          end

          roots = server_certificates
          default_store = default_roots if roots.nil?
          variables = roots ? environment_ca_variables : used_openssl_variables
          Log.certificate_authorities_from_environment(logger, variables) unless variables.empty?
          certificate, key, chain = client_certificate
          Log.certificate_verification_skipped(logger) if insecure_skip_verify
          TlsSettings.new(roots: roots, default_store: default_store, server_name: server_name,
                          skip_verify: insecure_skip_verify ? true : false, certificate: certificate, key: key,
                          chain: chain)
        end

        # What replaces OpenSSL's default CAs when set.
        OPENSSL_VARIABLES = [OpenSSL::X509::DEFAULT_CERT_FILE_ENV, OpenSSL::X509::DEFAULT_CERT_DIR_ENV].freeze
        private_constant :OPENSSL_VARIABLES

        private

        def used_openssl_variables
          allow_ca_from_environment ? OPENSSL_VARIABLES.select { |name| ENV.key?(name) } : []
        end

        # OpenSSL's default CAs. Read now rather than left to Net::HTTP, whose own default store was read
        # when openssl was loaded, from whatever the variables named then.
        def default_roots
          store = OpenSSL::X509::Store.new
          if allow_ca_from_environment || OPENSSL_VARIABLES.none? { |name| ENV.key?(name) }
            store.set_default_paths
          else
            file = OpenSSL::X509::DEFAULT_CERT_FILE
            directory = OpenSSL::X509::DEFAULT_CERT_DIR
            store.add_file(file) if File.file?(file)
            store.add_path(directory) if File.directory?(directory)
          end
          store
        end

        def server_certificates
          if trust_store_file
            unless server_certificate_file.nil? && blank?(server_certificate_pem) && server_certificate_directory.nil?
              raise ArgumentError, "A trust store and PEM CA certificates can't be given together."
            end

            return trust_store_certificates(trust_store_file)
          end

          if server_certificate_file
            certificates(read_certificate_file(server_certificate_file), server_certificate_file)
          elsif !blank?(server_certificate_pem)
            certificates(server_certificate_pem.b, "server_certificate_pem")
          elsif server_certificate_directory
            # Each file is checked with the folders above it, so the directory itself must be one only
            # trusted principals can add a file to.
            Dir.children(server_certificate_directory).sort.map { |name| File.join(server_certificate_directory, name) }
               .select { |path| File.file?(path) }
               .flat_map { |path| certificates(read_certificate_file(path), path) }
          end
        end

        # A CA certificate file's text. Certificates aren't secret.
        def read_certificate_file(file) = read_trusted(file, MAX_PEM_BYTES)

        # file's contents through TrustedFile with file_trust: a binary String, or yielded in a
        # SecretBuffer wiped afterwards. Every way it can't be read is an ArgumentError naming the file.
        def read_trusted(file, max_bytes, &)
          SecureFile::TrustedFile.read(file, file_trust || SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY, max_bytes, &)
        rescue IOError, SystemCallError, UnauthorizedAccessError, InvalidDataError => e
          raise ArgumentError, "Could not read #{file}: #{e.message}"
        end

        def certificates(pem, source)
          found = pem.scan(CERTIFICATE_PEM).map { |block| OpenSSL::X509::Certificate.new(block) }
          raise ArgumentError, "#{source} holds no PEM-encoded certificate." if found.empty?

          found
        rescue OpenSSL::X509::CertificateError => e
          raise ArgumentError, "Could not read the CA certificate(s) in #{source}: #{e.message}"
        end

        # The trust store's certificates without a private key.
        def trust_store_certificates(file)
          store = load_key_store(file, trust_store_password, "trust store")
          roots = store.ca_certs || []
          raise ArgumentError, "The trust store #{file} holds no trusted certificate." if roots.empty?

          roots
        end

        # [certificate, key, chain] for the client to present, or nil.
        def client_certificate
          has_certificate = !client_certificate_file.nil? || !blank?(client_certificate_pem)
          has_key = !client_certificate_key_file.nil? || !blank?(client_certificate_key_pem)
          if client_key_store_file
            if has_certificate || has_key
              raise ArgumentError, "A client key store and a PEM client certificate or key can't be given together."
            end

            return client_certificate_from_store(client_key_store_file)
          end
          raise ArgumentError, "A client certificate and its key must be given together." if has_certificate != has_key
          return nil unless has_certificate

          pem_certificate_and_key
        end

        def pem_certificate_and_key
          certificates = read_pem(client_certificate_file, client_certificate_pem) { |pem| pem.scan(CERTIFICATE_PEM) }
                         .map { |block| OpenSSL::X509::Certificate.new(block) }
          if certificates.empty?
            raise ArgumentError,
                  "Could not read the client certificate and key: no certificate found."
          end

          key = read_pem(client_certificate_key_file, client_certificate_key_pem) { |pem| private_key(pem) }
          unless certificates.first.check_private_key(key)
            raise ArgumentError, "Could not read the client certificate and key: the key isn't the certificate's."
          end

          [certificates.first, key, certificates.drop(1)]
        rescue OpenSSL::X509::CertificateError, OpenSSL::PKey::PKeyError => e
          raise ArgumentError, "Could not read the client certificate and key: #{e.message}"
        end

        # Yields a PEM file's contents, or pem's, as a binary String wiped once the block returns.
        def read_pem(file, pem, &)
          return read_trusted(file, MAX_PEM_BYTES) { |buffer| buffer.with_bytes(&) } if file

          copy = [pem].pack("a*") # binary, and sharing no buffer with pem, unlike pem.b
          begin
            yield copy
          ensure
            ArrayUtility.zero_memory(copy)
          end
        end

        # The PEM's private key. Read with an empty passphrase: with none, OpenSSL asks for one on the
        # terminal when the key is encrypted, and loads it with whatever is typed.
        def private_key(pem)
          OpenSSL::PKey.read(pem, "")
        rescue OpenSSL::PKey::PKeyError
          raise unless pem.include?("ENCRYPTED")

          raise ArgumentError, "Could not read the client certificate and key: an encrypted PEM key isn't supported. " \
                               "Use a PKCS#12 client key store (client_key_store_file) with a protected password."
        end

        # The client key store's certificate with a private key: the one client_key_store_thumbprint
        # names, or its only one. OpenSSL reads one private key from a PKCS#12 file.
        def client_certificate_from_store(file)
          store = load_key_store(file, client_key_store_password, "client key store")
          certificate = store.certificate
          if store.key.nil? || certificate.nil?
            raise ArgumentError, "The client key store #{file} holds no private key."
          end

          if client_key_store_thumbprint && !thumbprint?(certificate, client_key_store_thumbprint)
            raise ArgumentError,
                  "The client key store #{file} holds no private key for the certificate " \
                  "#{client_key_store_thumbprint}."
          end

          [certificate, store.key, store.ca_certs || []]
        end

        def thumbprint?(certificate, thumbprint)
          OpenSSL::Digest::SHA1.hexdigest(certificate.to_der).casecmp?(thumbprint.delete(" "))
        end

        # Reads the PKCS#12 file, unlocked with the password protected_password holds: decrypted only for
        # that, and wiped once it has been read.
        def load_key_store(file, protected_password, what)
          if protected_password.nil? || protected_password.empty?
            raise ArgumentError, "The #{what} #{file} needs its password, protected: VaultTlsOptions.protect_password."
          end
          if password_protector.nil?
            raise ArgumentError, "The #{what}'s password needs the protector that protected it: set password_protector."
          end

          password = decrypt_password(protected_password, what)
          begin
            read_trusted(file, MAX_KEY_STORE_BYTES) do |contents|
              contents.with_bytes do |der|
                refuse_unprotected(der, file, what)
                password.with_bytes { |text| OpenSSL::PKCS12.new(der, text) }
              end
            end
          rescue OpenSSL::PKCS12::PKCS12Error => e
            # A wrong password is reported as a PKCS12Error.
            raise ArgumentError, "Could not read the #{what} #{file}: #{e.message}"
          ensure
            password.close
          end
        end

        # Checked before OpenSSL opens the store, which may accept one its password doesn't protect.
        def refuse_unprotected(der, file, what)
          reason = Pkcs12Protection.unprotected(der)
          return if reason.nil?

          raise ArgumentError, "Could not read the #{what} #{file}: it isn't protected by its password: #{reason}"
        end

        def decrypt_password(protected_password, what)
          password_protector.decrypt_bytes(protected_password)
        rescue FormatError, CryptographicError, KeyError, ArgumentError
          raise ArgumentError, "The #{what}'s password isn't protected by password_protector: give " \
                               "VaultTlsOptions.protect_password(password_protector, password), never the password " \
                               "itself.",
                cause: nil
        end

        def blank?(pem) = pem.nil? || pem.empty?
      end

      # What a connection to Vault is made with: VaultTlsOptions#settings, read and parsed. Frozen.
      class TlsSettings
        attr_reader :server_name, :certificate, :key, :chain

        # roots: the CAs to trust, instead of those in default_store (an OpenSSL::X509::Store).
        def initialize(roots: nil, default_store: nil, server_name: nil, skip_verify: false, certificate: nil,
                       key: nil, chain: [])
          @custom_roots = !roots.nil?
          @store = roots ? store(roots) : default_store
          @server_name = server_name
          @skip_verify = skip_verify
          @certificate = certificate
          @key = key
          @chain = chain || []
          freeze
        end

        def skip_verify? = @skip_verify
        def custom_roots? = @custom_roots

        # Configures http (a Net::HTTP) for TLS 1.2 or later with these settings.
        def apply(http)
          http.min_version = OpenSSL::SSL::TLS1_2_VERSION
          if @skip_verify
            http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          else
            http.verify_mode = OpenSSL::SSL::VERIFY_PEER
            http.cert_store = @store
            apply_server_name(http) if @server_name
          end
          return unless @certificate

          http.cert = @certificate
          http.key = @key
          http.extra_chain_cert = @chain unless @chain.empty?
        end

        private

        # Vault's certificate must be issued to server_name rather than the address's host.
        def apply_server_name(http)
          name = @server_name
          http.verify_hostname = false
          http.verify_callback = lambda do |verified, context|
            verified && (context.error_depth != 0 || OpenSSL::SSL.verify_certificate_identity(context.current_cert,
                                                                                              name))
          end
        end

        # Issued for TLS servers, as OpenSSL's own validation requires: otherwise any certificate the CA
        # issued under Vault's name - a client certificate, say - could stand in for Vault's.
        def store(roots)
          store = OpenSSL::X509::Store.new
          store.purpose = OpenSSL::X509::PURPOSE_SSL_SERVER
          roots.each { |root| store.add_cert(root) }
          store
        end
      end
    end
  end
end
