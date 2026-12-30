# frozen_string_literal: true

require "logger"

module HkdfGuard
  module Diagnostics
    # A log message: the text, plus the event's id and .NET name ("OperationFailed"), and the exception
    # when there is one, for a structured formatter to read. A String, so any Logger prints it as it is,
    # and always one line (see LogText): an exception's message can hold what a secret store answered.
    class LogMessage < String
      attr_reader :event_id, :event_name, :exception

      def initialize(text, event_id:, event_name:, exception: nil)
        text = LogText.single_line(text)
        super(exception ? "#{text} (#{exception.class}: #{LogText.single_line(exception.message)})" : text)
        @event_id = event_id
        @event_name = event_name
        @exception = exception
      end
    end

    # The log events every HkdfGuard port writes, with the .NET port's event ids, levels and wording.
    # Each takes any Logger-compatible object (nil writes nothing). Critical maps to FATAL.
    # Ids 3-5 and 11-13 are retired and never reused.
    module Log
      module_function

      def sensitive_operation_logged(logger, operation_name, name)
        write(logger, Logger::DEBUG, 1, "SensitiveOperationLogged", "#{operation_name} completed for #{name}.")
      end

      def operation_failed(logger, operation_name, exception)
        write(logger, Logger::ERROR, 2, "OperationFailed", "#{operation_name} failed.", exception)
      end

      def ephemeral_key_rotated(logger, key_version)
        write(logger, Logger::INFO, 6, "EphemeralKeyRotated",
              "Ephemeral key rotated: version #{key_version} is now current.")
      end

      def ephemeral_key_rotation_failed(logger, key_version, exception)
        write(logger, Logger::ERROR, 7, "EphemeralKeyRotationFailed",
              "Ephemeral key rotation failed; version #{key_version} stays current until the next attempt.", exception)
      end

      def ephemeral_key_retired(logger, key_version)
        write(logger, Logger::INFO, 8, "EphemeralKeyRetired",
              "Ephemeral key retired: version #{key_version} has been removed and its key zeroed; " \
              "values encrypted under it no longer decrypt.")
      end

      def ephemeral_key_retirement_failed(logger, key_version, exception)
        write(logger, Logger::ERROR, 9, "EphemeralKeyRetirementFailed",
              "Ephemeral key version #{key_version} was removed from the ring, but disposing it failed.", exception)
      end

      def encryption_budget_warning(logger, encryption_count, encryption_limit)
        write(logger, Logger::WARN, 10, "EncryptionBudgetWarning",
              "This key has performed #{encryption_count} encryptions of its #{encryption_limit} limit; " \
              "rotate it before the limit, when it stops encrypting.")
      end

      def ephemeral_key_rotation_started(logger, key_version, reason)
        write(logger, Logger::INFO, 14, "EphemeralKeyRotationStarted",
              "Early ephemeral key rotation started: version #{key_version} can no longer encrypt (#{reason}).")
      end

      def native_key_access_suspended(logger, key)
        write(logger, Logger::FATAL, 15, "NativeKeyAccessSuspended",
              "Key access suspended for #{key}: the native library could not refresh it and its policy fails " \
              "closed. Calls fail until a refresh succeeds; see the native audit log.")
      end

      def native_key_access_resumed(logger, key)
        write(logger, Logger::INFO, 16, "NativeKeyAccessResumed", "Key access resumed for #{key}.")
      end

      def native_encryption_limit_reached(logger, key)
        write(logger, Logger::ERROR, 17, "NativeEncryptionLimitReached",
              "#{key} has reached its encryption limit: it no longer encrypts; values under it still decrypt.")
      end

      def native_key_rotation_required(logger, key, remedy)
        write(logger, Logger::FATAL, 18, "NativeKeyRotationRequired",
              "#{key} has passed the native policy's encrypt_max_age_seconds and no longer encrypts; " \
              "values under it still decrypt. #{remedy}")
      end

      def native_payload_expired(logger, key)
        write(logger, Logger::FATAL, 19, "NativePayloadExpired",
              "#{key} has passed the native policy's max_age_seconds, or its DEK is dated in the future: " \
              "it no longer encrypts or decrypts.")
      end

      # Ruby only (from 100: .NET's binder has no such event): HkdfGuardOptions.from_h ignored keys
      # it doesn't know, leaving their settings at the defaults.
      def unknown_options_ignored(logger, names)
        write(logger, Logger::WARN, 100, "UnknownOptionsIgnored",
              "Ignored unknown HkdfGuard options #{names}; their settings keep their defaults.")
      end

      # Ruby only: HkdfGuardOptions.from_h was given an option a second time, under another spelling
      # ("Path" and "path"), and kept the first.
      def repeated_options_ignored(logger, names)
        write(logger, Logger::WARN, 101, "RepeatedOptionsIgnored",
              "Ignored HkdfGuard options given a second time under another spelling: #{names}; the first " \
              "spelling's settings apply.")
      end

      def write(logger, severity, event_id, event_name, text, exception = nil)
        return if logger.nil?

        logger.add(severity, LogMessage.new(text, event_id: event_id, event_name: event_name, exception: exception),
                   "HkdfGuard")
      end
      private_class_method :write
    end
  end
end
