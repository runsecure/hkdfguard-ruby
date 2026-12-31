# frozen_string_literal: true

require "test_helper"

class LogTest < Minitest::Test
  Log = HkdfGuard::Diagnostics::Log

  def test_every_event_has_the_dotnet_id_level_and_text
    logger = HkdfGuardTest::RecordingLogger.new
    failure = RuntimeError.new("boom")
    Log.sensitive_operation_logged(logger, "op", "name")
    Log.operation_failed(logger, "op", failure)
    Log.ephemeral_key_rotated(logger, 3)
    Log.ephemeral_key_rotation_failed(logger, 3, failure)
    Log.ephemeral_key_retired(logger, 2)
    Log.ephemeral_key_retirement_failed(logger, 2, failure)
    Log.encryption_budget_warning(logger, 10, 20)
    Log.ephemeral_key_rotation_started(logger, 3, "limit")
    Log.native_key_access_suspended(logger, "Key file 'k'")
    Log.native_key_access_resumed(logger, "Key file 'k'")
    Log.native_encryption_limit_reached(logger, "Key file 'k'")
    Log.native_key_rotation_required(logger, "Key file 'k'", "Deploy.")
    Log.native_payload_expired(logger, "Key file 'k'")

    assert_equal [1, 2, 6, 7, 8, 9, 10, 14, 15, 16, 17, 18, 19], logger.event_ids
    assert_equal [Logger::DEBUG, Logger::ERROR, Logger::INFO, Logger::ERROR, Logger::INFO, Logger::ERROR,
                  Logger::WARN, Logger::INFO, Logger::FATAL, Logger::INFO, Logger::ERROR, Logger::FATAL,
                  Logger::FATAL], logger.entries.map(&:severity)
    assert_equal "op completed for name.", logger.entries[0].message
    assert_equal "op failed. (RuntimeError: boom)", logger.entries[1].message
    assert_same failure, logger.entries[1].message.exception
    assert_equal "OperationFailed", logger.entries[1].message.event_name
    assert_equal "Ephemeral key rotated: version 3 is now current.", logger.entries[2].message
    assert_equal "HkdfGuard", logger.entries[0].progname
  end

  def test_ruby_only_events_start_at_one_hundred
    logger = HkdfGuardTest::RecordingLogger.new
    Log.unknown_options_ignored(logger, "EphemeralKeyStorag, KeyFiles:0:Pth")
    Log.repeated_options_ignored(logger, "path (after Path)")

    assert_equal [100, 101], logger.event_ids
    assert_equal Logger::WARN, logger.entries[1].severity
    assert_equal "RepeatedOptionsIgnored", logger.entries[1].message.event_name
    assert_equal "Ignored HkdfGuard options given a second time under another spelling: path (after Path); the " \
                 "first spelling's settings apply.", logger.entries[1].message
    assert_equal Logger::WARN, logger.entries[0].severity
    assert_equal "UnknownOptionsIgnored", logger.entries[0].message.event_name
    assert_equal "Ignored unknown HkdfGuard options EphemeralKeyStorag, KeyFiles:0:Pth; their settings keep their " \
                 "defaults.", logger.entries[0].message
  end

  # P-14: what a store or gateway answered is in an error's message.
  def test_a_message_is_one_line_whatever_the_error_holds
    logger = HkdfGuardTest::RecordingLogger.new
    Log.operation_failed(logger, "op", RuntimeError.new("no\r\nFATAL forged\e[2J\u2028x\u202Ey"))
    Log.operation_failed(logger, "op", RuntimeError.new("caf\xC3\xA9 \xFF\n".b))
    Log.sensitive_operation_logged(logger, "op", "a\nb caf\u00e9")

    assert_equal ["op failed. (RuntimeError: no??FATAL forged?[2J?x?y)", "op failed. (RuntimeError: caf\u00e9 ??)",
                  "op completed for a?b caf\u00e9."], logger.entries.map(&:message)
  end

  def test_single_line_takes_any_encoding_and_leaves_its_argument
    text = "\u00e9\n".encode(Encoding::UTF_16LE).freeze

    assert_equal "\u00e9?", HkdfGuard::Diagnostics::LogText.single_line(text)
    assert_equal "", HkdfGuard::Diagnostics::LogText.single_line(nil)
  end

  def test_nil_logger_writes_nothing
    assert_nil Log.ephemeral_key_rotated(nil, 1)
  end

  def test_a_standard_logger_prints_the_text
    io = StringIO.new
    Log.native_key_access_resumed(Logger.new(io), "Key file 'k'")

    assert_includes io.string, "Key access resumed for Key file 'k'."
  end
end
