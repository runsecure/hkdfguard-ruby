# frozen_string_literal: true

require_relative "../../../test/support/helper"
require_relative "../../../test/support/telemetry"
require "minitest/mock"
require "stringio"
require "tmpdir"
require "fileutils"
require "hkdfguard/integration/hashicorp_vault"
require_relative "../../../test/support/secrets"
require_relative "../../../test/support/trusted_folder"
require_relative "../../../test/support/certificates"
require_relative "../../../test/support/hand_built_pfx"
require_relative "../../../test/support/fake_vault"

module VaultTest
  V = HkdfGuard::Integration::HashiCorpVault
  S = HkdfGuardTest::Secrets
  Certs = HkdfGuardTest::Certificates
  FakeVault = HkdfGuardTest::FakeVault
  HandBuiltPfx = HkdfGuardTest::HandBuiltPfx

  TOKEN = "hvs.CAESIJ-test-token"

  module_function

  # A protector for tokens on a fresh ring, and the ring.
  def protector(purpose = "HkdfGuard.Test.Token")
    ring = S.ring
    [ring.create_protector(purpose), ring]
  end

  # A clock that moves only when told.
  class Clock
    attr_accessor :now

    def initialize(now = 100.0) = @now = now
    def call = @now
    def advance(seconds) = @now += seconds
  end
end
