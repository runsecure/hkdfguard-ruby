# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # The Vault client's log events, with the .NET port's ids, levels and wording. A query can
      # hold credentials (secret_id, token), so it is never logged. A path can name a secret, so it is
      # given only with sensitive logging on (Cache::LoggedNames), as is a redirect's beyond its server.
      module Log
        module_function

        def retrying(logger, method, path, failure, retry_number, retry_max, delay)
          write(logger, Logger::WARN, 1, "Retrying",
                "Vault request #{method} #{logged_path(path)} failed (#{logged_failure(failure, path)}); " \
                "retry #{retry_number} of #{retry_max} in #{GoDuration.format(delay)}.")
        end

        # location: a URI, without its query.
        def following_redirect(logger, method, path, location)
          target = Cache::LoggedNames.shown? ? location : "#{location.scheme}://#{location.host}:#{location.port}"
          write(logger, Logger::INFO, 2, "FollowingRedirect",
                "Vault redirected #{method} #{logged_path(path)} to #{target}; following it.")
        end

        def certificate_verification_skipped(logger)
          write(logger, Logger::WARN, 3, "CertificateVerificationSkipped",
                "Vault's TLS certificate is not being verified (insecure_skip_verify, VAULT_SKIP_VERIFY): anyone " \
                "between this process and Vault can read every token and secret. Use this for a throwaway dev " \
                "server only.")
        end

        # variables: the names of those that said which CAs to trust.
        def certificate_authorities_from_environment(logger, variables)
          write(logger, Logger::WARN, 4, "CertificateAuthoritiesFromEnvironment",
                "The certificate authorities Vault's TLS certificate may chain to come from the environment " \
                "(#{variables.join(', ')}): whoever can set it chooses which server is trusted as Vault.")
        end

        def logged_path(path) = Cache::LoggedNames.shown? ? path : Cache::LoggedNames::WITHHELD
        private_class_method :logged_path

        # The transport's own failures quote the request.
        def logged_failure(failure, path)
          Cache::LoggedNames.withhold(failure, path, path.delete_prefix("/v1/"))
        end
        private_class_method :logged_failure

        def write(logger, severity, event_id, event_name, text)
          return if logger.nil?

          logger.add(severity, Diagnostics::LogMessage.new(text, event_id: event_id, event_name: event_name),
                     "HkdfGuard.Integration.HashiCorpVault")
        end
        private_class_method :write
      end
    end
  end
end
