# frozen_string_literal: true

# Loaded first by every gem's test_helper. Starts coverage of that gem's own lib folder when the
# Rakefile asks for it, then Minitest.
if ENV["HKDFGUARD_COVERAGE"] == "1"
  require "simplecov"
  gem_dir = ENV.fetch("HKDFGUARD_GEM_DIR")
  SimpleCov.start do
    root gem_dir
    coverage_dir File.join(__dir__, "..", "..", "coverage", File.basename(gem_dir))
    enable_coverage :branch
    add_filter "/test/"
    # Generated from Vault's OpenAPI document; the generator's own tests cover what it writes.
    add_filter "/generated/"
    minimum_coverage line: 100, branch: 100
  end
end

require "minitest/autorun"
require "json"

module HkdfGuardTest
  FIXTURES = File.expand_path("../fixtures", __dir__)

  def self.fixture_json(name)
    JSON.parse(File.read(File.join(FIXTURES, name)))
  end

  def self.vectors
    @vectors ||= fixture_json("aead-sessions-v1-vectors.json")
  end

  def self.corpus
    @corpus ||= fixture_json("corpus-dotnet-0.9.2.json")
  end

  # A mutable binary copy, as a caller hands plaintext in: the library wipes it.
  def self.bytes(text)
    String.new(text, encoding: Encoding::BINARY)
  end

  def self.hex(text)
    [text].pack("H*")
  end
end

module Minitest
  # A test class that defines one of the methods Minitest keeps a test's result in - a helper
  # named failures, say - throws its results away: its errors and failed assertions land in the
  # helper's return value, and the test passes whatever happens. Refused as it is defined.
  class Test
    RESULT_METHODS = %i[failures failures= assertions assertions= name name= time time= metadata metadata=
                        capture_exceptions run result_code passed? skipped? error? failure].freeze

    def self.method_added(name)
      if RESULT_METHODS.include?(name)
        raise NameError, "#{self}##{name} would replace Minitest's own and hide this class's test results; " \
                         "rename it."
      end

      super
    end
  end

  module Assertions
    # object's inspect and to_s show none of secrets (Strings, compared ignoring case), so an object
    # holding a token, a password or a secret's name can be logged or shown in a console.
    def assert_inspect_hides(object, *secrets)
      shown = "#{object.inspect}\n#{object}".downcase

      secrets.each { |secret| refute_includes shown, secret.downcase, "#{object.class}#inspect shows a secret" }
    end
  end
end
