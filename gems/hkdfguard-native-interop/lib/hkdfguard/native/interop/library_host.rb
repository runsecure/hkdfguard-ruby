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
          mac_os: -> { MacOs::Loader.new(MacOs::System.new).load },
          linux: -> { Linux::Loader.new(Linux::System.new).load }
        }.freeze
        # :nocov:

        @gate = Mutex.new
        @loaded = nil

        class << self
          # [LoadedLibrary, NativeBinding], loading and verifying the library on first use. Loads the
          # installed library, so it runs in the native integration tests; the platform choice is load's.
          # :nocov:
          def current
            @gate.synchronize do
              @loaded ||= begin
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
            raise Abstractions::PlatformNotSupportedError, "HkdfGuard has no native library for '#{host_os}'." unless loader

            loader.call
          end
        end
      end
    end
  end
end
