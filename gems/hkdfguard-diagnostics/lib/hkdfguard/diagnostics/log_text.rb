# frozen_string_literal: true

module HkdfGuard
  module Diagnostics
    # Text from outside the process - a secret store's error message, a gateway's reason phrase - made
    # safe to put in a log line or an error message.
    module LogText
      # Control characters (line breaks and terminal escapes among them), invisible formatting
      # characters (such as the ones that reverse text's direction), and Unicode's line and paragraph
      # separators.
      UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/
      private_constant :UNSAFE

      module_function

      # text (anything with to_s) as valid UTF-8 on one line: each UNSAFE character, and each byte that
      # isn't text, replaced by "?", so it can't pose as a log line of its own.
      def single_line(text)
        text = text.to_s
        # Bytes read off a connection carry no encoding: UTF-8 if anything.
        text = text.dup.force_encoding(Encoding::UTF_8) if text.encoding == Encoding::BINARY
        text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "?").scrub("?").gsub(UNSAFE, "?")
      end
    end
  end
end
