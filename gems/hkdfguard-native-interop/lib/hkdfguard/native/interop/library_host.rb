# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Loads this platform's native library once per process, through that platform's verifying
      # loader, and binds its functions. A failed load isn't cached, so a fixed installation is
      # picked up on the next call, as the loaders themselves behave.
      module LibraryHost
        # Each runs only on its own platform, in the native integration tests.
        # :nocov:
        LOADERS = {
          windows: -> { Windows::Loader.new(Windows::System.new).load },
          mac_os: -> { MacOs::Loader.new(MacOs::System.new, allow_user_install: mac_user_install_allowed?).load },
          linux: -> { Linux::Loader.new(Linux::System.new).load }
        }.freeze
        # :nocov:

        @gate = Mutex.new
        @current = nil
        @mac_user_install_allowed = false

        class << self
          # Whether the macOS loader may use the per-user install (allow_mac_user_install). Read by the
          # loader while @gate is held, so it takes no lock.
          def mac_user_install_allowed? = @mac_user_install_allowed

          # See Interop.allow_mac_user_install. Once the library is loaded, which install it came from is
          # settled: a call that would have changed that is refused rather than looking as if it took
          # effect. Other platforms have no per-user install, so there a call is never refused.
          def allow_mac_user_install(platform = Platform.current)
            @gate.synchronize do
              return if @mac_user_install_allowed

              if @current
                return unless platform == :mac_os

                raise InvalidOperationError,
                      "The HkdfGuard native library is already loaded: call allow_mac_user_install before the " \
                      "library is first used (the first key opened, or ProcessHardening.apply)."
              end
              @mac_user_install_allowed = true
            end
            nil
          end

          # [LoadedLibrary, NativeBinding], loading and verifying the library on first use. Loads the
          # installed library, so it runs in the native integration tests; the platform choice is load's.
          # :nocov:
          def current
            @gate.synchronize do
              @current ||= begin
                library = load
                [library, NativeBinding.new(FiddleApi.from_handle(library.handle))]
              end
            end
          end
          # :nocov:

          # The platform decision, with the platform and loaders passed in so every branch can be
          # tested on any platform.
          def load(platform = Platform.current, loaders = LOADERS, host_os: RbConfig::CONFIG["host_os"])
            loader = loaders[platform]
            raise PlatformNotSupportedError, "HkdfGuard has no native library for '#{host_os}'." unless loader

            loader.call
          end
        end
      end
    end
  end
end
