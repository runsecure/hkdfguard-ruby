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

  def test_the_real_loaders_cover_the_three_platforms
    assert_equal %i[windows mac_os linux], I::LibraryHost::LOADERS.keys
  end
end
