# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Supplies a Vault token, protected: as the token protector of whatever uses it encrypted it
      # (token_protector.encrypt(token)), never the token itself - VaultClient's, or
      # HashiCorpVaultSecretCache's. Asked once per request or fetch; the token is decrypted only to put
      # it in that request's X-Vault-Token header, and that copy is wiped once the request has gone.
      # Logging in, renewing and replacing tokens are the provider's business, so any auth method can
      # sit behind it; StaticVaultToken is a token you already hold. Code that runs before there is a
      # key ring uses a VaultTokenSource instead.
      module VaultTokenProvider
        # The token to make the next request with, protected by the user's token protector. A token
        # that isn't fails the request with InvalidOperationError.
        def token = raise(NotImplementedError, "#{self.class} must define token")
      end

      # A token held only in protected form: one issued elsewhere (VAULT_TOKEN, say), or one Vault
      # returned to a VaultClient, which protects it as it reads the response. Nothing renews or
      # replaces it, so once it expires or is revoked every request fails with 403.
      #
      # The protected form is encrypted under the ring's key of the moment. A ring that rotates and
      # retires keys (one with ephemeral keys does, by default) would leave it undecryptable once that
      # version retires, failing every request until restart; #keep_current, or .protect given the
      # ring, has it encrypted again under each new key while the old one still decrypts.
      # HashiCorpVaultSecretCache does that for a StaticVaultToken it is given; a VaultClient has no
      # ring, so for one, use them.
      class StaticVaultToken
        include VaultTokenProvider

        # protected_token: the token as its user's token protector protected it, never the token
        # itself; see .protect.
        def initialize(protected_token)
          unless protected_token.is_a?(String) && !protected_token.strip.empty?
            raise ArgumentError, "A protected Vault token is required."
          end

          @protected_token = protected_token.dup.freeze
          @rotation_lock = Mutex.new
          @on_rotated = nil
        end

        # Protects token (wiped) with token_protector - the protector the client or cache is given -
        # and holds only the result. Given key_ring, the ring token_protector is on, it is also kept
        # encrypted under the ring's current key as the ring rotates (#keep_current): pass it for a
        # ring that retires keys.
        def self.protect(token_protector, token, key_ring: nil)
          raise ArgumentError, "A token protector is required." if token_protector.nil?

          result = protect_once(token_protector, token)
          return result if key_ring.nil?

          result.keep_current(token_protector, key_ring)
          # A rotation between the encryption and the registration would have gone unseen.
          result.send(:re_encrypt, token_protector)
          result
        end

        def self.protect_once(token_protector, token)
          Plaintext.consume(token) do |bytes|
            unless VaultHttp.valid_token?(bytes)
              raise ArgumentError,
                    "A Vault token is printable ASCII, with no spaces."
            end

            # A SecretBuffer, not bytes.dup: a dup of a long token shares its buffer, and neither
            # the protector's wipe of the dup nor consume's of bytes would reach that buffer.
            plaintext = SecretBuffer.from(bytes, keep_source: true)
            begin
              new(token_protector.encrypt(plaintext))
            ensure
              plaintext.close
            end
          end
        end
        private_class_method :protect_once

        # Has key_ring re-encrypt this token with token_protector, a protector on that ring, each time
        # a new key version becomes current - before the version it superseded can retire - so the
        # token keeps decrypting for as long as the ring does. Call it as soon as the token is
        # protected (for a login's auth.client_token, on the response): a rotation before the call
        # isn't seen. A later call replaces an earlier one. A re-encryption that fails (the token isn't
        # protected by token_protector) leaves the token as it was, so the request that uses it fails
        # as it would have. Returns this token.
        def keep_current(token_protector, key_ring)
          raise ArgumentError, "A token protector is required." if token_protector.nil?
          raise ArgumentError, "A key ring is required." if key_ring.nil?

          on_rotated = ->(_version) { re_encrypt(token_protector) }
          # Held here because a ring may hold it only weakly: it lives exactly as long as this token.
          @rotation_lock.synchronize { @on_rotated = on_rotated }
          key_ring.add_rotation_callback(&on_rotated)
          self
        end

        def token = @protected_token
        def to_s = @protected_token
        def inspect = "#<#{self.class.name} (protected)>"

        private

        # Decrypts into a SecretBuffer, encrypts under the current key, swaps, wipes. Quietly: the ring
        # ignores a callback's error, and a request still reports a token that won't decrypt.
        def re_encrypt(token_protector)
          @rotation_lock.synchronize do
            plaintext = VaultHttp.decrypt_token(token_protector, @protected_token)
            begin
              @protected_token = token_protector.encrypt(plaintext).dup.freeze
            ensure
              plaintext.close
            end
          rescue InvalidOperationError
            nil # Not decryptable with token_protector: left as it was.
          end
        end
      end

      # Supplies a Vault token in plaintext, for code that runs before there is a key ring to protect
      # it with. Getting the token is the source's job, so any auth method can sit behind it;
      # StaticVaultTokenSource is a token you already hold. Once there is a key ring, prefer a
      # VaultTokenProvider, which hands its token over protected.
      module VaultTokenSource
        # The token to make the next request with, in a new SecretBuffer the caller closes. A token
        # that is empty or isn't printable ASCII without spaces fails the operation.
        def token = raise(NotImplementedError, "#{self.class} must define token")
      end

      # A token issued elsewhere - VAULT_TOKEN, say - held in a SecretBuffer and wiped on close.
      class StaticVaultTokenSource
        include VaultTokenSource

        # token: wiped once copied. Raises ArgumentError unless it is 1-MAX_TOKEN_LENGTH printable ASCII
        # characters, with no spaces.
        def initialize(token)
          @token = Plaintext.consume(token) do |bytes|
            unless VaultHttp.valid_token?(bytes) && bytes.bytesize <= VaultHttp::MAX_TOKEN_LENGTH
              raise ArgumentError,
                    "A Vault token is 1-#{VaultHttp::MAX_TOKEN_LENGTH} printable ASCII characters, with no spaces."
            end

            SecretBuffer.from(bytes, keep_source: true)
          end
        end

        # A copy of the token. Raises ObjectDisposedError once closed.
        def token
          raise ObjectDisposedError, "The token source has been closed." if @token.closed?

          @token.with_bytes { |bytes| SecretBuffer.from(bytes, keep_source: true) }
        end

        # Wipes the token. A request made afterwards fails.
        def close = @token.close

        def inspect = "#<#{self.class.name}#{' closed' if @token.closed?}>"
      end
    end
  end
end
