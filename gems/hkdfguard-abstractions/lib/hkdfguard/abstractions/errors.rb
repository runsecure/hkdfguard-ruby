# frozen_string_literal: true

module HkdfGuard
  # Included by every error HkdfGuard raises, so `rescue HkdfGuard::Error` catches them all. Each is
  # also a subclass of the Ruby error it is closest to. No message ever carries key, plaintext,
  # token or secret bytes.
  module Error; end

  # A cryptographic operation failed (.NET's CryptographicException).
  class CryptographicError < StandardError
    include Error
  end

  # A value was altered, its AAD differs, or it was encrypted under another key or algorithm.
  class AuthenticationTagMismatchError < CryptographicError; end

  # A key may not encrypt any more; rotate it. Decryption still works. A CryptographicError, so code
  # that already rescues one around encrypt keeps rescuing it.
  class EncryptionLimitReachedError < CryptographicError; end

  # No key is registered for a version, or it was retired.
  class KeyNotFoundError < KeyError
    include Error
  end

  # A stored value isn't in the expected format (.NET's FormatException).
  class FormatError < StandardError
    include Error
  end

  # A file or response isn't what it must be: too large, malformed (.NET's InvalidDataException).
  class InvalidDataError < StandardError
    include Error
  end

  # The object's state doesn't allow the call (.NET's InvalidOperationException).
  class InvalidOperationError < StandardError
    include Error
  end

  # The object has been closed.
  class ObjectDisposedError < InvalidOperationError; end

  # A file or folder isn't trusted, or access was refused (.NET's UnauthorizedAccessException).
  class UnauthorizedAccessError < StandardError
    include Error
  end

  # A file the operation needs doesn't exist.
  class FileNotFoundError < IOError
    include Error

    attr_reader :path

    def initialize(message = nil, path: nil)
      super(message)
      @path = path
    end
  end

  # Not available on this platform, or from this implementation (.NET's PlatformNotSupportedException).
  class PlatformNotSupportedError < StandardError
    include Error
  end

  # A security check refused to go on (.NET's SecurityException) - for example the native library
  # failing its verification.
  class SecurityCheckError < StandardError
    include Error
  end

  # Several failures, every one of which was attempted.
  class AggregateError < StandardError
    include Error

    attr_reader :errors

    def initialize(message, errors)
      super(message)
      @errors = errors.dup.freeze
    end
  end
end
