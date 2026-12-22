# frozen_string_literal: true

require "fiddle"
require "rbconfig"
require "hkdfguard/abstractions"

module HkdfGuard
  module Native
    # The binding to the native HkdfGuard library: its status codes, its function groups, the rules
    # every call follows, and the per-platform loaders that verify the library before loading it.
    module Interop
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
require_relative "interop/linux/loader"
require_relative "interop/linux/system"
require_relative "interop/windows/loader"
require_relative "interop/windows/system"
require_relative "interop/library_host"
require_relative "interop/hkdfguard_native"
require_relative "interop/process_hardening"
require_relative "interop/session_memory"
