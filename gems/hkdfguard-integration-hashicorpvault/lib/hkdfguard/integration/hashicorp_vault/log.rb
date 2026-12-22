# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # The Vault client's log events, with the .NET port's ids, levels and wording. Paths only: a
      # query can hold credentials (secret_id, token), so it is never logged.
      module Log
        module_function

        def retrying(logger, method, path, failure, retry_number, retry_max, delay)
          write(logger, Logger::WARN, 1, :retrying,
                "Vault request #{method} #{path} failed (#{failure}); retry #{retry_number} of #{retry_max} in " \
                "#{GoDuration.format(delay)}.")
        end

        def following_redirect(logger, method, path, location)
          write(logger, Logger::INFO, 2, :following_redirect,
                "Vault redirected #{method} #{path} to #{location}; following it.")
        end

        def certificate_verification_skipped(logger)
          write(logger, Logger::WARN, 3, :certificate_verification_skipped,
                "Vault's TLS certificate is not being verified (insecure_skip_verify, VAULT_SKIP_VERIFY): anyone " \
                "between this process and Vault can read every token and secret. Use this for a throwaway dev " \
                "server only.")
        end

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
