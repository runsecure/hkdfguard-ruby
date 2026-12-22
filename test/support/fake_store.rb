# frozen_string_literal: true

require_relative "certificates"
require_relative "fake_vault"

module HkdfGuardTest
  # A cloud secret store's REST API, faked: a FakeVault (any paths it is given handlers for) serving
  # https with a certificate for 127.0.0.1 from the test CA, and a store trusting that CA.
  module FakeStore
    module_function

    def start = FakeVault.new(ssl_context: FakeVault.ssl_context(Certificates.server))

    def cert_store = OpenSSL::X509::Store.new.tap { |store| store.add_cert(Certificates.ca.certificate) }
  end
end
