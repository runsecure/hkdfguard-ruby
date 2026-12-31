# frozen_string_literal: true

module HkdfGuard
  module Native
    # Turns a native status into the error spec §11 gives it. Every message names the service and the
    # key (its file, or "native ephemeral key"), and adds the library's own description. No message
    # carries plaintext, AAD, a value, a payload or a secret.
    module NativeErrors
      S = Interop::NativeStatus

      # Which folders are allowed differs by platform; the library's description, in the detail that
      # follows, names this platform's setting and defaults.
      OUTSIDE_ROOTS_ADVICE = "The file is not beneath a folder the native policy allows key files in; move it " \
                             "beneath one, or add its folder to the policy."

      # What fixes MemoryProtectionFailed on Windows when SessionUseVbsEnclave is not set: the library
      # locks 28 KiB per session (4 KiB more once per process), which the process's minimum working set
      # limits, and leaves raising it to the host: Interop::SessionMemory.reserve.
      WINDOWS_WORKING_SET_ADVICE = " On Windows this usually means the process's minimum working set is too " \
                                   "small for the sessions it holds: before the first session, call " \
                                   "HkdfGuard::Native::Interop::SessionMemory.reserve(sessions) with the " \
                                   "sessions the process holds at once (SessionMaxSessions plus the native " \
                                   "ephemeral keys held), which raises it by 4 KiB plus 28 KiB per session."

      FILE_INVALID = [S::FILE_TOO_SHORT, S::FILE_TOO_LONG, S::FILE_PLAINTEXT_KEY, S::FILE_MALFORMED].freeze
      PAYLOAD_REFUSED = [S::PAYLOAD_MALFORMED, S::PAYLOAD_UNSUPPORTED, S::KEK_FINGERPRINT_MISMATCH].freeze

      module_function

      # A native policy setting as this platform's policy spells it: Linux's policy.toml, the macOS
      # policy, or the Windows registry values (where they differ from macOS').
      def policy_setting(platform, linux, mac_os, windows = nil)
        case platform
        when :linux then linux
        when :windows then windows || mac_os
        else mac_os
        end
      end

      # The error for status, in phase (:open - the session-opening probe - :encrypt or :decrypt).
      def map(status, phase, key, native, platform: Interop::Platform.current)
        detail = detail(status, native)
        case status
        when S::FILE_NOT_FOUND, S::FILE_ACCESS_DENIED, S::FILE_UNTRUSTED, S::FILE_OUTSIDE_ROOTS, S::FILE_IO,
             *FILE_INVALID
          file_error(status, phase, key, detail)
        when S::SESSION_SUSPENDED, S::SESSION_LIMIT_REACHED, S::ENCRYPTION_LIMIT_REACHED, S::KEY_ROTATION_REQUIRED,
             S::PAYLOAD_EXPIRED, S::MEMORY_PROTECTION_FAILED
          policy_error(status, key, detail, platform)
        else key_error(status, phase, key, detail)
        end
      end

      # NativeSecretSource's column of §11: a file status unwrapped, as when a key file is opened, and
      # a failed authentication explained for a secret.
      def map_secret(status, secret, native, platform: Interop::Platform.current)
        return map(status, :open, secret, native, platform: platform) unless status == S::PAYLOAD_AUTH_FAILED

        CryptographicError.new("#{secret}: the secret could not be unwrapped - wrong service or secret name, or " \
                               "the file was altered. #{detail(status, native)}")
      end

      # A file status during an operation comes from a reopen: wrapped in a CryptographicError, so
      # code that rescues it around encrypt keeps working.
      def file_error(status, phase, key, detail)
        file = key.secret_name ? "protected-secret file" : "key file"
        error = case status
                when S::FILE_NOT_FOUND
                  FileNotFoundError.new("#{key}: the #{file} was not found. #{detail}", path: key.key_file_path)
                when S::FILE_ACCESS_DENIED, S::FILE_UNTRUSTED
                  UnauthorizedAccessError.new("#{key}: the #{file} was refused. #{detail}")
                when S::FILE_OUTSIDE_ROOTS then UnauthorizedAccessError.new("#{key}: #{OUTSIDE_ROOTS_ADVICE} #{detail}")
                when S::FILE_IO then IOError.new("#{key}: the #{file} could not be read. #{detail}")
                else InvalidDataError.new("#{key}: the #{file} is not a valid #{file}. #{detail}")
                end
        phase == :open ? error : with_cause(CryptographicError, "#{key} could not be reopened. #{error.message}", error)
      end

      def policy_error(status, key, detail, platform)
        setting = ->(*names) { policy_setting(platform, *names) }
        case status
        when S::SESSION_SUSPENDED
          CryptographicError.new("Key access is suspended: the native library could not refresh #{key} and its " \
                                 "policy fails closed; see the native audit log. #{detail}")
        when S::SESSION_LIMIT_REACHED
          limit = if key.key_file_path.nil?
                    setting.call("[session] max_wrapped_sessions", "SessionMaxWrappedSessions")
                  else
                    setting.call("[session] max_sessions", "SessionMaxSessions")
                  end
          CryptographicError.new("#{key}: the native policy's #{limit} is reached, so no session could be opened " \
                                 "for it. #{detail}")
        when S::ENCRYPTION_LIMIT_REACHED
          EncryptionLimitReachedError.new("#{key} has reached its encryption limit; values under it still decrypt. " \
                                          "#{detail}")
        when S::KEY_ROTATION_REQUIRED
          EncryptionLimitReachedError.new(
            "#{key} has passed the native policy's " \
            "#{setting.call('[payloads] encrypt_max_age_seconds', 'PayloadEncryptMaxAgeSeconds')} and no longer " \
            "encrypts; values under it still decrypt. #{detail}"
          )
        when S::PAYLOAD_EXPIRED
          CryptographicError.new("#{key} has passed the native policy's " \
                                 "#{setting.call('[payloads] max_age_seconds', 'PayloadMaxAgeSeconds')}, or its " \
                                 "DEK is dated in the future. #{detail}")
        else
          locked = setting.call("require_locked_memory / use_secretmem", "SessionRequireLockedMemory",
                                "SessionRequireLockedMemory / SessionUseVbsEnclave")
          advice = platform == :windows ? WINDOWS_WORKING_SET_ADVICE : ""
          CryptographicError.new("#{key}: the native library could not protect the key's memory, as the policy's " \
                                 "#{locked} demand.#{advice} #{detail}")
        end
      end

      def key_error(status, phase, key, detail)
        case status
        when S::ALGORITHM_UNSUPPORTED
          message = "#{key}: the native library can't use #{key.algorithm}. #{detail}"
          phase == :open ? PlatformNotSupportedError.new(message) : CryptographicError.new(message)
        when S::CIPHERTEXT_MALFORMED
          CryptographicError.new("#{key}: the native library refused a value as malformed; this is a bug. #{detail}")
        when S::CIPHERTEXT_AUTH_FAILED
          AuthenticationTagMismatchError.new("#{key}: the value was altered, its AAD differs, or it was encrypted " \
                                             "under another algorithm or DEK than this key's (#{key.algorithm}).")
        when S::PAYLOAD_AUTH_FAILED
          CryptographicError.new("#{key}: the wrapped DEK failed authentication under the service's KEK. #{detail}")
        when *PAYLOAD_REFUSED
          CryptographicError.new("#{key}: the native library refused the wrapped DEK. #{detail}")
        when S::KEK_NOT_FOUND
          CryptographicError.new("#{key}: no KEK is provisioned for service '#{key.service_name}' " \
                                 "(hkdfguard provision). #{detail}")
        when S::KEK_ACCESS_DENIED
          CryptographicError.new("#{key}: this identity may not use the KEK of service '#{key.service_name}'. " \
                                 "#{detail}")
        when S::NOT_SUPPORTED
          PlatformNotSupportedError.new("#{key}: the installed native library lacks the functions this needs. " \
                                        "#{detail}")
        when S::INVALID_ARGUMENT, S::BUFFER_TOO_SMALL
          CryptographicError.new("#{key}: the native library refused the call's arguments; this is a bug in the " \
                                 "binding. #{detail}")
        else CryptographicError.new("#{key}: the native library failed. #{detail}")
        end
      end

      # The library's description of status and its name and number; the code alone when describing
      # fails or knows nothing.
      def detail(status, native)
        description = begin
          native.describe(status)
        rescue StandardError
          nil
        end
        code = "(native status #{Interop::NativeStatus.name(status)}, #{status})"
        description ? "#{description} #{code}" : code
      end

      # An error of class with message whose cause is inner, as `raise ..., cause:` would make it.
      def with_cause(error_class, message, inner)
        raise error_class, message, cause: inner
      rescue error_class => e
        e
      end

      private_class_method :file_error, :policy_error, :key_error, :detail, :with_cause
    end
  end
end
