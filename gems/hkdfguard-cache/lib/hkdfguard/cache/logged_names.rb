# frozen_string_literal: true

module HkdfGuard
  module Cache
    # How an error message names a secret. A failed fetch's error is logged (Diagnostics::Log
    # .operation_failed) and recorded on its span, and a secret's name is logged only with sensitive
    # logging on (Telemetry::CACHE's flag), so a message names the secret only then. The caller knows
    # which name it asked for.
    module LoggedNames
      WITHHELD = "[name withheld]"

      module_function

      # Whether a message may name the secret: sensitive logging is on.
      def shown? = Diagnostics::Telemetry::CACHE.enable_sensitive_logging

      # "secret 'name'" with sensitive logging on, else "a secret".
      def secret(name) = shown? ? "secret '#{name}'" : "a secret"

      # The message for a store that answered a request for name with another secret's, answered.
      def mismatch(store, name, answered)
        return "#{store} answered a request for secret '#{name}' with '#{answered}'." if shown?

        "#{store} answered a request for a secret with another secret's name."
      end

      # text (such as a store's own error message) with name, in any case, replaced by WITHHELD unless
      # sensitive logging is on.
      def withhold(text, name)
        return text if shown? || name.nil? || name.empty?

        text.gsub(/#{Regexp.escape(name)}/i, WITHHELD)
      end
    end
  end
end
