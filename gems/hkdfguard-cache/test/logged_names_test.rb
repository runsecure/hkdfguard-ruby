# frozen_string_literal: true

require_relative "test_helper"

class LoggedNamesTest < Minitest::Test
  Names = HkdfGuard::Cache::LoggedNames

  class PathError < StandardError
    attr_reader :path, :code

    def initialize(message, path:, code:)
      super(message)
      @path = path
      @code = code
    end
  end

  # What raise_withheld raises for error, raised while handling an Errno that quotes the path.
  def withheld(error, name)
    begin
      raise Errno::EACCES, "/secrets/#{name}"
    rescue Errno::EACCES
      begin
        raise error
      rescue StandardError => e
        Names.raise_withheld(e, name)
      end
    end
  rescue StandardError => e
    e
  end

  # L12 (second review): the copy has the same class and fields, the name withheld from its message
  # and String fields, and no cause (a span records the cause chain, and this one quotes the path).
  def test_a_named_error_is_raised_again_withheld_and_without_its_cause
    original = PathError.new("Could not read '/secrets/PROD-DB-ADMIN'.", path: "/secrets/prod-db-admin", code: 13)
    raised = withheld(original, "PROD-DB-ADMIN")

    refute_same original, raised
    assert_instance_of PathError, raised
    assert_equal "Could not read '/secrets/[name withheld]'.", raised.message
    assert_equal ["/secrets/[name withheld]", 13], [raised.path, raised.code]
    assert_nil raised.cause
    refute_nil raised.backtrace
  end

  def test_a_name_is_withheld_as_urls_and_json_spell_it
    text = 'GET /v1/a%20b%2Fc, /v1/a%20b/c, ?n=a+b%2Fc and "A b/c"'

    assert_equal 'GET /v1/[name withheld], /v1/[name withheld], ?n=[name withheld] and "[name withheld]"',
                 Names.withhold(text, "a b/c")
    assert_equal "[name withheld] [name withheld]", Names.withhold("db-admin db", "db", nil, "", "db-admin")
    assert_equal "db", Names.withhold("db", nil)
  end

  # P-2: a span records the cause chain, so a name in a cause alone is withheld too.
  def test_an_error_whose_cause_alone_names_it_loses_its_cause
    raised = begin
      begin
        raise Errno::EACCES, "/secrets/prod-db"
      rescue Errno::EACCES
        raise PathError.new("Could not read it.", path: "/x", code: 1)
      end
    rescue PathError => e
      assert_raises(PathError) { Names.raise_withheld(e, "prod-db") }
    end

    assert_equal "Could not read it.", raised.message
    assert_nil raised.cause
  end

  def test_an_error_not_naming_it_or_with_sensitive_logging_on_is_raised_unchanged
    plain = PathError.new("Could not read it.", path: "/x", code: 1)

    assert_same plain, assert_raises(PathError) { Names.raise_withheld(plain, "PROD-DB-ADMIN") }
    named = PathError.new("Could not read 'PROD-DB-ADMIN'.", path: "/x", code: 1)

    HkdfGuardTest.with_sensitive_logging(HkdfGuard::Diagnostics::Telemetry::CACHE) do
      assert_same named, withheld(named, "PROD-DB-ADMIN")
    end
  end
end
