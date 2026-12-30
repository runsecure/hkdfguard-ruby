# frozen_string_literal: true

require "fiddle"
require "rbconfig"
require "hkdfguard/abstractions"

module HkdfGuard
  module Native
    # The binding to the native HkdfGuard library: its status codes, its function groups, the rules
    # every call follows, and the per-platform loaders that verify the library before loading it.
    module Interop
      # Lets this process load the HkdfGuard native library from the per-user install on macOS,
      # ~/.hkdfguard/v1, when there is no system-wide one at /Library/Application Support/HkdfGuard/v1.
      # Without it, a per-user install is refused with SecurityCheckError.
      #
      # For developer machines. The library is verified by its path and then loaded by it, so in a
      # folder the user can write, another process of the same user could install an older signed
      # release, or swap in a library of its own between the two - one that would be handed every DEK.
      # Production hosts install system-wide, where only root can write.
      #
      # Call it before the library is first used: before the first key is opened, or
      # ProcessHardening.apply. It does nothing on Windows and Linux, which have no per-user install, and
      # nothing if the system-wide install is there. Raises InvalidOperationError on macOS when the
      # library is already loaded without it.
      def self.allow_mac_user_install = LibraryHost.allow_mac_user_install
    end
  end
end

require_relative "interop/native_status"
require_relative "interop/status_descriptions"
require_relative "interop/native_binding"
require_relative "interop/fiddle_api"
require_relative "interop/file_status"
require_relative "interop/mac_os/revocation_policy"
require_relative "interop/mac_os/loader"
require_relative "interop/mac_os/system"
require_relative "interop/linux/elf"
require_relative "interop/linux/package_version"
require_relative "interop/linux/loader"
require_relative "interop/linux/system"
require_relative "interop/windows/loader"
require_relative "interop/windows/system"
require_relative "interop/library_host"
require_relative "interop/hkdfguard_native"
require_relative "interop/process_hardening"
require_relative "interop/session_memory"
