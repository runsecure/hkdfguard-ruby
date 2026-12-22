# frozen_string_literal: true

require "openssl"
require "rbconfig"
require "hkdfguard/abstractions"
require "hkdfguard/options"
require "hkdfguard/secure_file"

module HkdfGuard
  module Options
    # Where a service's certificate comes from, as configuration (.NET HkdfGuard.Options.Certificate):
    # CertificateOptions, CertificateOptionsValidator and CertificateOptionsLoader.
    module Certificate
      # The operating system this is: :windows, :macos, :linux, or :other, which no native source is
      # for.
      def self.platform(host_os = RbConfig::CONFIG["host_os"])
        case host_os
        when /mswin|mingw|cygwin/ then :windows
        when /darwin/ then :macos
        when /linux/ then :linux
        else :other
        end
      end
    end
  end
end

require_relative "certificate/options"
require_relative "certificate/thumbprints"
require_relative "certificate/distinguished_name"
require_relative "certificate/validator"
require_relative "certificate/loaded_certificate"
require_relative "certificate/openssl_provider"
require_relative "certificate/pkcs12_protection"
require_relative "certificate/loader"
