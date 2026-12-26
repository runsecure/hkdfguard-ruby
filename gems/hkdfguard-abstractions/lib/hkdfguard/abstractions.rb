# frozen_string_literal: true

require "hkdfguard/diagnostics"
require_relative "abstractions/errors"
require_relative "abstractions/text"
require_relative "abstractions/unmarshallable"
require_relative "abstractions/secret_bytes"
require_relative "abstractions/plaintext"
require_relative "abstractions/pkcs12_protection"
require_relative "abstractions/aead_algorithm"
require_relative "abstractions/aead_value"
require_relative "abstractions/key_tracking_value"
require_relative "abstractions/service_names"
require_relative "abstractions/protected_configuration_purpose"
require_relative "abstractions/interfaces"
require_relative "abstractions/protected_cache_base"

module HkdfGuard
  # The rules and types every HkdfGuard gem shares, and the interfaces between them.
  module Abstractions
  end
end
