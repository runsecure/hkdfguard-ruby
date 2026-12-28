# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # Loads the certificate CertificateOptions names, as a LoadedCertificate, once the options pass
      # the validator: from a PKCS#12 or PEM file, or a certificate file whose key a Linux OpenSSL
      # provider holds. Every file is read through SecureFile::TrustedFile, so one only administrators
      # (and file_trust) could have written is refused; the key's password is decrypted from a protected
      # cache only to open it, and wiped. The certificate must then have the pinned thumbprint, its
      # private key when one is required, and be valid now.
      class CertificateOptionsLoader
        # Far more than any certificate chain or key file holds; a wrong path can't make a read run on.
        MAX_FILE_BYTES = 1024 * 1024
        CERTIFICATE_PEM = /-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/m
        ENCRYPTED_BEGIN = "-----BEGIN ENCRYPTED PRIVATE KEY-----"
        ENCRYPTED_END = "-----END ENCRYPTED PRIVATE KEY-----"
        PEM_BEGIN = "-----BEGIN "
        PEM_DASHES = "-----"
        PRIVATE_KEY = "PRIVATE KEY"
        TPM_KEY_BEGIN = "-----BEGIN TSS2 PRIVATE KEY-----"
        TPM_KEY_END = "-----END TSS2 PRIVATE KEY-----"
        # The object identifiers a TPM 2.0 key file starts with, in DER: a loadable, importable or sealed
        # key (2.23.133.10.1.3, .4 and .5).
        TPM_KEY_TYPES = [3, 4, 5].map { |type| [6, 6, 0x67, 0x81, 5, 0x0A, 1, type].pack("C*").freeze }.freeze
        STORES = { windows: "Windows certificate store", macos: "macOS keychain" }.freeze

        # passwords: a protected cache (an Abstractions::ProtectedReadOnlyCache) holding the secret
        # File.PasswordSecretName names; needed only for a key file with a password.
        # clock: returns the time now; Time.now unless given.
        # file_trust: who besides administrators may have written the files (a SecureFile::KeyFileTrust);
        # administrators only unless given.
        # platform: the operating system (Certificate.platform's values); this one unless given.
        # validator: checks the options (#validate returning failures); a CertificateOptionsValidator for
        # platform unless given.
        # store_reader: for the Windows and macOS sources, called with the source (:windows or :macos),
        # the store's name and its location, returning the store's certificates as LoadedCertificates.
        # The Ruby port reads neither store itself (a store's key isn't one OpenSSL can use), so there is
        # no default.
        def initialize(passwords: nil, clock: nil, file_trust: nil, platform: Certificate.platform, validator: nil,
                       store_reader: nil)
          @passwords = passwords
          @clock = clock || -> { Time.now }
          @file_trust = file_trust || SecureFile::KeyFileTrust::ADMINISTRATORS_ONLY
          @platform = platform
          @validator = validator || CertificateOptionsValidator.new(platform: platform)
          @store_reader = store_reader
        end

        # The certificate options names. Raises Options::ValidationError for options the validator
        # refuses; KeyNotFoundError when the password source holds no secret by the password's name;
        # CryptographicError for a file that can't be read as its format, a certificate file that holds
        # a private key too, a key that isn't the
        # certificate's, or a certificate without the pinned thumbprint; InvalidOperationError for a
        # certificate without its required private key or not valid now; and what TrustedFile raises for
        # a file it refuses.
        def load(options)
          failures = @validator.validate(options)
          raise ValidationError, failures unless failures.empty?

          thumbprint = Thumbprints.normalize(options.thumbprint)
          check(open_source(options, thumbprint), options, thumbprint)
        end

        private

        def open_source(options, thumbprint)
          required = options.require_private_key
          if options.windows then from_store(:windows, options.windows, required, thumbprint)
          elsif options.macos then from_store(:macos, options.macos, required, thumbprint)
          elsif options.linux then from_provider(options.linux, required)
          else
            with_password(options.file, required) { |password| from_file(options.file, required, password) }
          end
        end

        def check(loaded, options, thumbprint)
          if thumbprint && !Thumbprints.matches?(loaded.certificate, thumbprint)
            raise CryptographicError, "The certificate '#{loaded.subject}' (thumbprint #{loaded.thumbprint}) isn't " \
                                      "the one Thumbprint pins (#{options.thumbprint})."
          end
          if options.require_private_key && !loaded.private_key?
            raise InvalidOperationError, "The certificate '#{loaded.subject}' has no private key."
          end
          return loaded if valid_now?(loaded.certificate)

          raise InvalidOperationError, "The certificate '#{loaded.subject}' is valid from #{utc(loaded.not_before)} " \
                                       "to #{utc(loaded.not_after)}, not now."
        end

        # Yields the file's password as a String wiped once the block returns, or nil when it has none
        # to read. A PKCS#12 file needs its password even for the certificate alone; a PEM certificate
        # without its key needs none.
        def with_password(file, require_private_key)
          name = file.format == "Pkcs12" || require_private_key ? file.password_secret_name : nil
          return yield nil if name.nil?

          if @passwords.nil?
            raise InvalidOperationError, "The certificate's key file has a password, but the loader was given no " \
                                         "password source to read it from."
          end
          password = @passwords.decrypt_bytes(name)
          raise missing_password(name) if password.nil?

          begin
            password.with_bytes do |bytes|
              # An empty secret is a missing password, never the empty one: a key under that is unprotected.
              raise missing_password(name) if bytes.empty?

              yield bytes
            end
          ensure
            password.close
          end
        end

        def missing_password(name)
          KeyNotFoundError.new("The password source holds no secret named '#{name}', or it is empty.")
        end

        def from_file(file, require_private_key, password)
          return from_pkcs12(file, password) if file.format == "Pkcs12"

          certificate, chain = certificate_file(file.path, "File.Path")
          return LoadedCertificate.new(certificate, nil, chain) unless require_private_key

          key = read(file.key_path) do |buffer|
            buffer.with_bytes { |pem| pem_key(pem, file.key_path, file.password_secret_name && password) }
          end
          with_key(certificate, key, chain, "in '#{file.key_path}'")
        end

        # The protection check reads the bytes before OpenSSL does, so its answer doesn't depend on the
        # OpenSSL version (3.0 refuses a file without a MAC given a password, 3.5 opens it). It covers a
        # file of certificates alone too: without a MAC, anyone who can write it can swap them.
        def from_pkcs12(file, password)
          path = file.path
          read(path) do |contents|
            contents.with_bytes do |der|
              allowed = file.allow_unprotected_private_key && file.password_secret_name.nil?
              refuse_unprotected(der, path) unless allowed
              loaded = loaded_pkcs12(OpenSSL::PKCS12.new(der, password || ""), path)
              # Read for its certificate alone (validation requires a password or the setting when the key
              # is needed), a file that opens with no password protects its key with nothing: left behind.
              next loaded if file.password_secret_name || allowed

              LoadedCertificate.new(loaded.certificate, nil, loaded.chain)
            end
          end
        rescue OpenSSL::PKCS12::PKCS12Error => e
          raise CryptographicError, pkcs12_problem(path, e.message)
        end

        # A PKCS#12 file must have a MAC, and any key in it be encrypted. File.AllowUnprotectedPrivateKey
        # accepts one that isn't so, but never where a password is named: that says the file has one.
        def refuse_unprotected(der, path)
          reason = Pkcs12Protection.unprotected(der)
          return if reason.nil?

          raise CryptographicError, "The PKCS#12 file '#{path}' isn't protected by its password: #{reason}. Export " \
                                    "it again with a password, or leave File.PasswordSecretName unset and set " \
                                    "File.AllowUnprotectedPrivateKey to accept it, for development only."
        end

        # The store's certificate with its key: OpenSSL names as the certificate the one matching the
        # key, and gives none when no certificate does. Without a key, its certificate or the first other.
        def loaded_pkcs12(store, path)
          others = store.ca_certs || []
          if store.key
            if store.certificate.nil?
              raise CryptographicError, "The PKCS#12 file '#{path}' holds a private key that is none of its " \
                                        "certificates' key."
            end

            return with_key(store.certificate, store.key, others, "in '#{path}'")
          end
          certificate = store.certificate || others.first
          raise CryptographicError, "The PKCS#12 file '#{path}' holds no certificate." if certificate.nil?

          LoadedCertificate.new(certificate, nil, others.reject { |other| other.equal?(certificate) })
        end

        def pkcs12_problem(path, message)
          if message.match?(/unsupported/i)
            return "The PKCS#12 file '#{path}' is encrypted with an algorithm OpenSSL 3 no longer supports by " \
                   "default (RC2, as older exports use): export it again with AES-256 (openssl pkcs12 -export " \
                   "-keypbe AES-256-CBC -certpbe AES-256-CBC ...)."
          end

          "The PKCS#12 file '#{path}' can't be read: its password is wrong, or it isn't a PKCS#12 file (#{message})."
        end

        # The key a PEM key file holds: encrypted when there is a password to open it with, as .NET's
        # CreateFromEncryptedPem insists, and never prompted for. With a password, OpenSSL is given the
        # one encrypted block alone, never the file: its reader tries DER first and skips blocks it
        # can't open, so the whole file could load a plain key beside an encrypted decoy.
        def pem_key(pem, path, password)
          return OpenSSL::PKey.read(pem, "") unless password

          with_only_block(pem, ENCRYPTED_BEGIN, ENCRYPTED_END) do |der|
            # The label alone proves nothing: OpenSSL ignores the password for a key in the clear under it.
            unless der && Pkcs12Protection.encrypted_private_key?(der)
              raise CryptographicError, "The key file '#{path}' holds no ENCRYPTED PRIVATE KEY, but " \
                                        "File.PasswordSecretName names a password for one."
            end

            OpenSSL::PKey.read(der, password)
          end
        rescue OpenSSL::PKey::PKeyError => e
          reason = password ? "its password is wrong, or it holds no private key" : "it holds no private key"
          raise CryptographicError, "The key file '#{path}' can't be read: #{reason} (#{e.message})."
        end

        # Yields the DER of the one private key block in pem, between the lines begin_line and end_line;
        # nil unless "PRIVATE KEY" appears in pem only in those two lines, so no other key (whatever
        # OpenSSL would make of its label) is beside it. Reads with byteindex, not a Regexp or byteslice:
        # their results can share pem's buffer, which then outlives the wipe. The block may be a key in the
        # clear, mislabelled, so its copies are wiped.
        def with_only_block(pem, begin_line, end_line)
          first = pem.byteindex(begin_line)
          last = first && pem.byteindex(end_line, first)
          return yield(nil) unless last && occurrences(pem, PRIVATE_KEY) == 2

          start = first + begin_line.bytesize
          text = "\0".b * (last - start)
          begin
            text.bytesplice(0, text.bytesize, pem, start, text.bytesize)
            der = text.unpack1("m")
            yield der
          ensure
            ArrayUtility.zero_memory(text)
            ArrayUtility.zero_memory(der)
          end
        end

        def occurrences(text, part)
          count = 0
          at = text.byteindex(part)
          while at
            count += 1
            at = text.byteindex(part, at + part.bytesize)
          end
          count
        end

        def from_provider(linux, require_private_key)
          certificate, chain = certificate_file(linux.certificate_file, "Linux.CertificateFile")
          return LoadedCertificate.new(certificate, nil, chain) unless require_private_key
          unless @platform == :linux
            raise PlatformNotSupportedError, "An OpenSSL provider key can only be opened on Linux."
          end

          OpenSslProvider.ensure_loaded(linux.provider)
          key = OpenSslProvider.usable(provider_key(linux))
          loaded = with_key(certificate, key, chain, "Linux.KeyUri names")
          prove_possession(loaded, linux.provider)
        end

        # Signs a random challenge with the key and checks it against the certificate, so a key the
        # provider decodes but can't use (a TPM without the key's parent, a locked token) fails now,
        # not at the first TLS handshake.
        def prove_possession(loaded, provider)
          challenge = Random.bytes(32)
          signature = loaded.private_key.sign("SHA256", challenge)
          return loaded if loaded.certificate.public_key.verify("SHA256", signature, challenge)

          raise CryptographicError, "The OpenSSL provider '#{provider}' signed with a key that isn't the certificate's."
        rescue OpenSSL::PKey::PKeyError => e
          raise CryptographicError, "The OpenSSL provider '#{provider}' holds the key Linux.KeyUri names but can't " \
                                    "sign with it (#{e.message})."
        end

        # The key through the provider's decoder: a pkcs11: URI as the PEM pkcs11-provider decodes, or
        # the key file's contents - only a TPM key blob, which just that TPM can use: OpenSSL would open a
        # key in the clear there too, around File.AllowUnprotectedPrivateKey.
        def provider_key(linux)
          uri = linux.key_uri
          return OpenSSL::PKey.read(OpenSslProvider.pkcs11_uri_pem(uri), "") if uri.start_with?("pkcs11:")

          read(uri.delete_prefix("file:")) do |buffer|
            buffer.with_bytes do |blob|
              unless tpm_key_blob?(blob)
                raise CryptographicError, "Linux.KeyUri names a file that isn't a TPM key blob (TSS2 PRIVATE KEY); a " \
                                          "key in the clear belongs in File, with a password."
              end

              OpenSSL::PKey.read(blob, "")
            end
          end
        rescue OpenSSL::PKey::PKeyError => e
          # The message leaves the URI out, which may name a PIN file.
          raise CryptographicError, "The OpenSSL provider '#{linux.provider}' can't open the key Linux.KeyUri names " \
                                    "(#{e.message})."
        end

        # Whether blob is the TCG's TPM 2.0 key file: PEM "TSS2 PRIVATE KEY", with no other key beside it,
        # or the DER sequence it encodes. It may be a misconfigured key in the clear, so nothing is copied
        # out of it but its first bytes, or the one TSS2 block, whose copies are wiped.
        def tpm_key_blob?(blob)
          return tpm_key_der?(blob) if blob.getbyte(0) == 0x30

          with_only_block(blob, TPM_KEY_BEGIN, TPM_KEY_END) { |der| !der.nil? && tpm_key_der?(der) }
        end

        # Whether der is a SEQUENCE whose first member is a TPM key's type.
        def tpm_key_der?(der)
          length = der.getbyte(1)
          return false unless der.getbyte(0) == 0x30 && length

          start = 2 + (length > 0x80 ? length & 0x7F : 0)
          TPM_KEY_TYPES.include?(der.byteslice(start, 8)&.b)
        end

        def with_key(certificate, key, chain, where)
          raise CryptographicError, "The key #{where} isn't the certificate's." unless matches?(certificate, key, where)

          LoadedCertificate.new(certificate, key, chain)
        end

        # OpenSSL raises ArgumentError for a public key, of any type (a generic PKey has no private?).
        def matches?(certificate, key, where)
          certificate.check_private_key(key)
        rescue ArgumentError
          raise CryptographicError, "The key #{where} is a public key: the certificate's private key is needed."
        end

        # The certificate in the file at path, which holds nothing secret, and any chain after it: refused
        # if it holds a private key, naming setting. A combined certificate-and-key PEM would otherwise
        # leave the key in a String nothing wipes. The key belongs in its own file (File.KeyPath), or in
        # the provider.
        def certificate_file(path, setting)
          read(path) do |buffer|
            buffer.with_bytes do |data|
              if private_key?(data)
                raise CryptographicError, "#{setting} holds a private key. Give the certificate alone there, and the " \
                                          "key in its own file or provider."
              end

              certificates(data, path)
            end
          end
        end

        # Whether any PEM block in data is a private key ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA
        # PRIVATE KEY", ...), going by its BEGIN line alone, so a damaged block counts too. Copies only
        # the label's end: a Regexp's match would share data's buffer, which then outlives the wipe.
        def private_key?(data)
          at = data.byteindex(PEM_BEGIN)
          while at
            finish = data.byteindex(PEM_DASHES, at + PEM_BEGIN.bytesize)
            return false if finish.nil?
            return true if data.byteslice(finish - PRIVATE_KEY.bytesize, PRIVATE_KEY.bytesize) == PRIVATE_KEY

            at = data.byteindex(PEM_BEGIN, finish)
          end
          false
        end

        # The certificate in data, PEM (with any chain after it) or DER.
        def certificates(data, path)
          blocks = data.scan(CERTIFICATE_PEM)
          found = blocks.empty? ? [OpenSSL::X509::Certificate.new(data)] : blocks.map { OpenSSL::X509::Certificate.new(_1) }
          [found.first, found.drop(1)]
        rescue OpenSSL::X509::CertificateError => e
          raise CryptographicError, "The file '#{path}' holds no certificate (#{e.message})."
        end

        # Chooses among the store's certificates with subject (and the pinned thumbprint): the one valid
        # now, with a private key when one is required, that expires last.
        def from_store(source, store, require_private_key, thumbprint)
          subject = store.subject && DistinguishedName.parse(store.subject)
          named = read_store(source, store).select do |candidate|
            (subject.nil? || subject.matches?(DistinguishedName.of(candidate.certificate.subject))) &&
              (thumbprint.nil? || Thumbprints.matches?(candidate.certificate, thumbprint))
          end
          chosen = named.select { |c| valid_now?(c.certificate) && (!require_private_key || c.private_key?) }
                        .max_by(&:not_after)
          chosen || raise(InvalidOperationError, store_problem(store, named.length, require_private_key, thumbprint))
        end

        def read_store(source, store)
          if @store_reader.nil?
            raise PlatformNotSupportedError,
                  "The #{STORES.fetch(source)} can't be read by HkdfGuard for Ruby: OpenSSL can't use the key a " \
                  "store holds. Export the certificate and its key to a PKCS#12 file and use File, or give the " \
                  "loader a store_reader."
          end

          @store_reader.call(source, store.store_name, store.store_location)
        end

        def store_problem(store, count, require_private_key, thumbprint)
          wanted = if store.subject.nil? then "whose thumbprint is #{thumbprint}"
                   elsif thumbprint.nil? then "whose subject is '#{store.subject}'"
                   else "whose subject is '#{store.subject}' and thumbprint #{thumbprint}"
                   end
          where = "#{store.store_location} #{store.store_name} store"
          return "The #{where} holds no certificate #{wanted}." if count.zero?

          "The #{where}'s #{count} certificate(s) #{wanted} are all " +
            (require_private_key ? "expired, not yet valid, or without a private key." : "expired or not yet valid.")
        end

        def read(path, &) = SecureFile::TrustedFile.read(path, @file_trust, MAX_FILE_BYTES, &)

        def valid_now?(certificate)
          now = @clock.call
          now.between?(certificate.not_before, certificate.not_after)
        end

        def utc(time) = time.utc.strftime("%Y-%m-%d %H:%M:%SZ")
      end
    end
  end
end
