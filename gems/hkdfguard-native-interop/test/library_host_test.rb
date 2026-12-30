# frozen_string_literal: true

require_relative "test_helper"

class LibraryHostTest < Minitest::Test
  include InteropTest

  def loaders = { windows: -> { :w }, mac_os: -> { :m }, linux: -> { :l } }

  def test_each_platform_uses_its_own_loader
    assert_equal :w, I::LibraryHost.load(:windows, loaders)
    assert_equal :m, I::LibraryHost.load(:mac_os, loaders)
    assert_equal :l, I::LibraryHost.load(:linux, loaders)
  end

  def test_another_platform_has_no_library
    error = assert_raises(HkdfGuard::PlatformNotSupportedError) do
      I::LibraryHost.load(:other, loaders, host_os: "freebsd14")
    end
    assert_equal "HkdfGuard has no native library for 'freebsd14'.", error.message
  end

  # The per-user install's opt-in, on a host in the given state, which is put back afterwards.
  def with_host(current: nil, allowed: false)
    host = I::LibraryHost
    names = %i[@current @mac_user_install_allowed]
    saved = names.map { |name| host.instance_variable_get(name) }
    names.zip([current, allowed]) { |name, value| host.instance_variable_set(name, value) }
    yield host
  ensure
    names.zip(saved) { |name, value| host.instance_variable_set(name, value) }
  end

  def test_the_mac_user_install_is_off_until_allowed
    with_host do |host|
      refute_predicate host, :mac_user_install_allowed?
      assert_nil I.allow_mac_user_install
      assert_predicate host, :mac_user_install_allowed?
      assert_nil I.allow_mac_user_install
    end
  end

  def test_the_mac_user_install_cant_be_allowed_once_the_library_is_loaded
    with_host(current: %i[library binding]) do |host|
      error = assert_raises(HkdfGuard::InvalidOperationError) { host.allow_mac_user_install(:mac_os) }
      assert_equal "The HkdfGuard native library is already loaded: call allow_mac_user_install before the library " \
                   "is first used (the first key opened, or ProcessHardening.apply).", error.message
      refute_predicate host, :mac_user_install_allowed?
      # No per-user install there, so nothing the call could have changed.
      assert_nil host.allow_mac_user_install(:linux)
    end
    with_host(current: %i[library binding], allowed: true) { |host| assert_nil host.allow_mac_user_install(:mac_os) }
  end

  def test_the_real_loaders_cover_the_three_platforms
    assert_equal %i[windows mac_os linux], I::LibraryHost::LOADERS.keys
  end
end
