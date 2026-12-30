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
        return "#{store} answered a request for a secret with another secret's name." unless shown?

        "#{store} answered a request for secret '#{name}' with '#{Diagnostics::LogText.single_line(answered)}'."
      end

      # text (such as a store's own error message) with each of names, in any case and as a URL or a
      # JSON string spells it, replaced by WITHHELD unless sensitive logging is on.
      def withhold(text, *names)
        return text if shown?

        forms = names.compact.reject(&:empty?).flat_map { |name| spellings(name) }.uniq
        return text if forms.empty?

        # Longest first, so one inside another doesn't leave the rest of it behind.
        pattern = forms.sort_by { |form| -form.length }.map { |form| Regexp.escape(form) }.join("|")
        text.gsub(/#{pattern}/i, WITHHELD)
      end

      # name as written, and as a URL's query or path and a JSON string hold it.
      def spellings(name)
        query = URI.encode_www_form_component(name).gsub("%7E", "~")
        segment = query.gsub("+", "%20")
        [name, query, segment, segment.gsub("%2F", "/"), JSON.generate(name)[1..-2]]
      end
      private_class_method :spellings

      # Whether a message in error's cause chain names name.
      def named_in_chain?(error, name)
        # Ruby refuses a circular cause, so the chain ends.
        while error
          return true if withhold(error.message, name) != error.message

          error = error.cause
        end
        false
      end
      private_class_method :named_in_chain?

      # Raises error again, or - when its message or a cause's names name, and sensitive logging is off -
      # a copy of the same class whose message has name withheld, with no cause: a span records the whole cause
      # chain (full_message), and a cause such as an Errno quotes the path. Call from a rescue.
      #
      # The copy is made afresh, not by error.exception(text): that clones the cause too, and raise's
      # cause: nil doesn't clear one already set. Its instance variables are error's, a String among
      # them (a FileNotFoundError's path) withheld as the message is.
      def raise_withheld(error, name)
        raise error unless named_in_chain?(error, name)

        text = withhold(error.message, name)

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
