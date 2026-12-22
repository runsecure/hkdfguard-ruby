# frozen_string_literal: true

module HkdfGuard
  module Abstractions
    # The rule binding an encrypted configuration value to the configuration key it is stored under,
    # identical in every port: the purpose is "HkdfGuard.EncryptedConfiguration:" + key with only the
    # ASCII letters a-z upper-cased, and the AAD is that purpose's UTF-8 bytes. Keys differing only in
    # ASCII case share a purpose; any other difference, non-ASCII case included, never does. A key
    # that isn't valid UTF-8 is refused.
    module ProtectedConfigurationPurpose
      PREFIX = "HkdfGuard.EncryptedConfiguration"

      module_function

      # The purpose for configuration_key - a protector name for KeyRing#create_protector.
      def for(configuration_key)
        aad_for(configuration_key).force_encoding(Text::UTF_8)
      end

      # The purpose as UTF-8 bytes (binary): the AAD a value stored under configuration_key is
      # encrypted with.
      def aad_for(configuration_key)
        raise ArgumentError, "The configuration key must not be empty." if configuration_key.nil? ||
                                                                           configuration_key.empty?

        key = Text.strict_utf8(configuration_key, "configuration key")
        "#{PREFIX}:".b << Text.ascii_upcase_bytes(key)
      end
    end
  end
end
