# frozen_string_literal: true

require_relative "test_helper"
require "minitest/mock"

class EncryptionBudgetTest < Minitest::Test
  include ManagedTest

  def test_defaults
    budget = M::EncryptionBudget.new

    assert_equal 2**31, budget.limit
    assert_equal 2**28, budget.warning_threshold
    assert_equal 0, budget.count
  end

  def test_rejects_bad_limits
    assert_equal "Limit must be positive.", assert_raises(ArgumentError) { M::EncryptionBudget.new(limit: 0) }.message
    assert_raises(ArgumentError) { M::EncryptionBudget.new(limit: 1.5) }
    assert_equal "Warning threshold must be between 1 and the limit.",
                 assert_raises(ArgumentError) { M::EncryptionBudget.new(warning_threshold: 0, limit: 5) }.message
    assert_raises(ArgumentError) { M::EncryptionBudget.new(warning_threshold: 6, limit: 5) }
    assert_raises(ArgumentError) { M::EncryptionBudget.new(warning_threshold: "1", limit: 5) }
  end

  def test_warns_exactly_once_and_stops_at_the_limit
    budget = M::EncryptionBudget.new(warning_threshold: 2, limit: 3)

    assert_equal [false, true, false], Array.new(3) { budget.consume }
    error = assert_raises(HkdfGuard::EncryptionLimitReachedError) { budget.consume }

    assert_equal "This key has reached its encryption limit of 3 and must be rotated; decryption still works.",
                 error.message
    assert_equal 3, budget.count
    assert_raises(HkdfGuard::EncryptionLimitReachedError) { budget.consume }
  end

  def test_counts_exactly_across_threads
    budget = M::EncryptionBudget.new(warning_threshold: 500, limit: 1000)
    warnings = Array.new(8) { Thread.new { Array.new(125) { budget.consume }.count(true) } }.sum(&:value)

    assert_equal 1, warnings
    assert_equal 1000, budget.count
  end

  def test_a_forked_child_cant_consume
    budget = M::EncryptionBudget.new
    budget.consume
    error = Process.stub(:pid, Process.pid + 1) { assert_raises(HkdfGuard::InvalidOperationError) { budget.consume } }

    assert_equal "This key was made in process #{Process.pid}, and this is #{Process.pid + 1}, a fork of it: each " \
                 "process would count the key's encryptions separately. Make keys after forking; decryption still " \
                 "works.", error.message
    assert_equal 1, budget.count
    budget.consume

    assert_equal 2, budget.count
  end
end
