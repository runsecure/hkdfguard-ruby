# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"

module HkdfGuard
  module Integration
    # Resolves the ${name} items in a template - a connection string, a configuration file - with
    # secrets from HkdfGuard's protected caches (.NET HkdfGuard.Integration.ConfigurationResolver),
    # together with the parts of ConfigurationResolver it uses, embedded as every other port embeds
    # them:
    #
    # - ProtectedCacheValueProvider: a ValueProvider over any ProtectedReadOnlyCache;
    #   ConfigurationResolverBuilder#add_protected_cache adds one.
    # - ResolvingProtectedCacheCollection: a ProtectedReadOnlyCache over several sources that
    #   resolves a value holding items on its first lookup, and caches the result encrypted.
    # - The resolver: ConfigurationItemTokenBase and DefaultToken, ConfigurationItemReader,
    #   ConfigurationItemResolver and ConfigurationResolverBuilder, ValueProvider, ValueProviderBase
    #   and CompositeValueProvider, and the errors they raise.
    #
    # Values are UTF-8 bytes, written into the caller's SecretBuffer and never made into a String
    # unless a caller opts in.
    module ConfigurationResolver
    end
  end
end

require_relative "configuration_resolver/errors"
require_relative "configuration_resolver/tokens"
require_relative "configuration_resolver/text"
require_relative "configuration_resolver/reader"
require_relative "configuration_resolver/value_providers"
require_relative "configuration_resolver/resolver"
require_relative "configuration_resolver/protected_cache_value_provider"
require_relative "configuration_resolver/builder"
require_relative "configuration_resolver/resolving_protected_cache_collection"
