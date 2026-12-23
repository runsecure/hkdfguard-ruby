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
      class StaticVaultToken
        include VaultTokenProvider

        # protected_token: the token as its user's token protector protected it, never the token
        # itself; see .protect.
        def initialize(protected_token)
          unless protected_token.is_a?(String) && !protected_token.strip.empty?
            raise ArgumentError, "A protected Vault token is required."
          end

          @protected_token = protected_token.dup.freeze
        end

        # Protects token (wiped) with token_protector - the protector the client or cache is given -
        # and holds only the result.
        def self.protect(token_protector, token)
          raise ArgumentError, "A token protector is required." if token_protector.nil?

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

        def token = @protected_token
        def to_s = @protected_token
        def inspect = "#<#{self.class.name} (protected)>"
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
