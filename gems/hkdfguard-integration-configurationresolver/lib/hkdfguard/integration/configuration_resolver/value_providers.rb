# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # The result of asking a ValueProvider for a value (.NET ValueStatus).
      module ValueStatus
        # The key was found and its value written.
        FOUND = :found
        # The key was not found. Nothing was written.
        NOT_FOUND = :not_found
        # The key was found, but its value doesn't fit in the room left. Nothing usable was written.
        DESTINATION_TOO_SMALL = :destination_too_small
      end

      # Provides configuration values by key (.NET IValueProvider). Values are UTF-8 bytes, so
      # .NET's TryGetChar is try_get_bytes here.
      module ValueProvider
        # [ValueStatus::FOUND, the value as a String] or [ValueStatus::NOT_FOUND, nil]. A String
        # can't be wiped reliably: prefer try_get_bytes for secrets.
        def try_get_value(key) = raise(NotImplementedError, "#{self.class} must define try_get_value")

        # Writes key's UTF-8 value into destination (a SecretBuffer) at offset, within the
        # destination.bytesize - offset bytes left. Returns [status, bytes written] - 0 unless FOUND.
        def try_get_bytes(key, destination, offset)
          raise(NotImplementedError, "#{self.class} must define try_get_bytes")
        end
      end

      # A value provider whose values are bytes, such as files or decrypted data. A subclass defines
      # try_get_bytes and find_byte_count; try_get_value reads the bytes into a SecretBuffer sized by
      # find_byte_count and decodes them. A value that keeps outgrowing its size, read after read,
      # raises ConfigurationKeyError with VALUE_UNSTABLE.
      class ValueProviderBase
        include ValueProvider

        MAX_READ_ATTEMPTS = 3

        # Raises ConfigurationKeyError when the value kept changing size while it was read.
        def try_get_value(key)
          MAX_READ_ATTEMPTS.times do
            byte_count = find_byte_count(key)
            return [ValueStatus::NOT_FOUND, nil] if byte_count.nil?

            buffer = SecretBuffer.new(byte_count)
            begin
              status, length = try_get_bytes(key, buffer, 0)
              if status == ValueStatus::FOUND
                return [status, buffer.read(0, length).force_encoding(Encoding::UTF_8).scrub("\uFFFD")]
              end
              return [status, nil] unless status == ValueStatus::DESTINATION_TOO_SMALL
            ensure
              buffer.close
            end
          end
          raise ConfigurationKeyError.new(key, ConfigurationKeyErrorCode::VALUE_UNSTABLE)
        end

        protected

        # The UTF-8 bytes needed to hold key's value - the room try_get_bytes needs - or nil when
        # the key isn't found.
        def find_byte_count(_key) = raise(NotImplementedError, "#{self.class} must define find_byte_count")
      end

      # Values from several providers in priority order (.NET CompositeValueProvider). Each lookup
      # asks them in the order given, and the first that has the key supplies the value. One that has
      # it but whose value doesn't fit ends the lookup with DESTINATION_TOO_SMALL rather than falling
      # through to a lower-priority value. A provider's error isn't caught. Put the provider you trust
      # most first.
      class CompositeValueProvider
        include ValueProvider

        # The providers, highest priority first.
        attr_reader :providers

        # Raises ArgumentError for no providers, or a nil among them.
        def initialize(*providers)
          raise ArgumentError, "At least one value provider is required." if providers.empty?
          raise ArgumentError, "The value providers must not contain nil." if providers.any?(&:nil?)

          @providers = providers.freeze
        end

        def try_get_value(key)
          @providers.each do |provider|
            status, value = provider.try_get_value(key)
            return [ValueStatus::FOUND, value] if status == ValueStatus::FOUND
          end
          [ValueStatus::NOT_FOUND, nil]
        end

        def try_get_bytes(key, destination, offset)
          @providers.each do |provider|
            status, written = provider.try_get_bytes(key, destination, offset)
            return [status, written] unless status == ValueStatus::NOT_FOUND
          end
          [ValueStatus::NOT_FOUND, 0]
        end
      end
    end
  end
end
