# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/data_encryption_key"

module HkdfGuard
  # A key ring's settings as plain data (.NET HkdfGuard.Options).
  module Options
    # The options fail validation; #failures lists every reason.
    class ValidationError < ArgumentError
      include HkdfGuard::Error

      attr_reader :failures

      def initialize(failures)
        @failures = failures.dup.freeze
        super("HkdfGuard options are invalid: #{failures.join(' ')}")
      end
    end
  end
end

require_relative "options/key_file_options"
require_relative "options/hkdfguard_options"
