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

      # Raises error again, or - when its message names name and sensitive logging is off - a copy of
      # the same class whose message has name withheld, with no cause: a span records the whole cause
      # chain (full_message), and a cause such as an Errno quotes the path. Call from a rescue.
      #
      # The copy is made afresh, not by error.exception(text): that clones the cause too, and raise's
      # cause: nil doesn't clear one already set. Its instance variables are error's, a String among
      # them (a FileNotFoundError's path) withheld as the message is.
      def raise_withheld(error, name)
        text = withhold(error.message, name)
        raise error if text == error.message

        copy = error.class.allocate
        Exception.instance_method(:initialize).bind_call(copy, text)
        error.instance_variables.each do |variable|
          value = error.instance_variable_get(variable)
          copy.instance_variable_set(variable, value.is_a?(String) ? withhold(value, name) : value)
        end
        copy.set_backtrace(error.backtrace)
        raise copy, cause: nil
      end
    end
  end
end
