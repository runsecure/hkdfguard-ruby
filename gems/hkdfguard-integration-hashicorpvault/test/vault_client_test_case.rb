# frozen_string_literal: true

# What the VaultClient tests share: fake Vaults closed after each test, and a client for one.
module VaultClientTestCase
  V = VaultTest::V
  C = V::VaultClient
  TOKEN = "hvs.client-token"

  def setup
    @protector, = VaultTest.protector(C::TOKEN_PURPOSE)
    @vaults = []
    @sleeps = []
  end

  def teardown
    @vaults.each(&:close)
  end

  def vault(**options)
    VaultTest::FakeVault.new(**options).tap { |fake| @vaults << fake }
  end

  def options(fake, **settings)
    V::VaultClientOptions.new(address: fake.address, token: V::StaticVaultToken.protect(@protector, +TOKEN), **settings)
  end

  def client(fake, logger: nil, **settings)
    C.new(@protector, options(fake, **settings), logger: logger, sleeper: @sleeps.method(:<<))
  end

  def ok(data) = [200, { "Content-Type" => "application/json" }, JSON.generate(data)]
end
