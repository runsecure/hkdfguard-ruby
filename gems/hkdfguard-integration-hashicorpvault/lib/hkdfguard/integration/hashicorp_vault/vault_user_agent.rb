# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # The User-Agent every request carries: library/version (OS; architecture; runtime), as
      # vault-client-go's.
      module VaultUserAgent
        module_function

        def value
          @value ||= create(library_version, RbConfig::CONFIG["host_os"], RbConfig::CONFIG["host_cpu"], RUBY_VERSION)
        end

        # This gem's version, or "" when it wasn't loaded as a gem.
        def library_version(specs = Gem.loaded_specs) = specs["hkdfguard-integration-hashicorpvault"]&.version.to_s

        def create(version, os, architecture, runtime)
          version = "0.0.0" if version.to_s.empty?
          # Only what a header can carry: an OS description could hold anything.
          "HkdfGuard.Integration.HashiCorpVault/#{version} (#{os}; #{architecture}; Ruby #{runtime})"
            .encode(Encoding::US_ASCII, invalid: :replace, undef: :replace, replace: " ")
            .gsub(/[^\x20-\x7E]/, " ").freeze
        end
      end
    end
  end
end
