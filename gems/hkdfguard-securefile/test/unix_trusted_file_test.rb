# frozen_string_literal: true

require_relative "test_helper"

# TrustedFile's Linux and macOS wiring against a fake system, on every OS: the path UnixChecks
# resolves is what gets opened, a relative path is taken from the working directory, and nothing is
# opened when a check fails. UnixChecks' own rules are in unix_checks_test.rb.
class UnixTrustedFileTest < Minitest::Test
  include SecureFileTest

  PATH = "/etc/hkdfguard/secrets.json"

  # FakeFs plus UnixSystem#open, which records what it was asked to open.
  class FakeSystem < FakeFs
    attr_reader :opened

    def initialize(...)
      super
      @opened = []
    end

    def open(resolved, path)
      @opened << [resolved, path]
      :file
    end
  end

  def setup
    @system = FakeSystem.new(
      "/" => SecureFileTest.status(0, 0, 0o755),
      "/etc" => SecureFileTest.status(0, 0, 0o755),
      "/etc/hkdfguard" => SecureFileTest.status(0, 0, 0o755),
      "/etc/hkdfguard/data" => SecureFileTest.status(0, 0, 0o755, :symbolic_link),
      PATH => SecureFileTest.status(0, 0, 0o644, :regular_file)
    )
    @system.links["/etc/hkdfguard/data"] = "."
  end

  def open_file(path) = SF::TrustedFile.open_unix(path, SF::KeyFileTrust::ADMINISTRATORS_ONLY, @system)

  def test_the_resolved_path_is_opened_and_the_given_one_names_it
    assert_equal :file, open_file("/etc/hkdfguard/data/secrets.json")
    assert_equal [[PATH, "/etc/hkdfguard/data/secrets.json"]], @system.opened
  end

  def test_a_relative_path_is_taken_from_the_working_directory
    Dir.stub(:pwd, "/etc") { open_file("hkdfguard/secrets.json") }

    assert_equal [[PATH, "hkdfguard/secrets.json"]], @system.opened
  end

  def test_nothing_is_opened_when_a_check_fails
    @system.statuses[PATH] = SecureFileTest.status(1000, 1000, 0o600, :regular_file)

    assert_raises(HkdfGuard::UnauthorizedAccessError) { open_file(PATH) }
    assert_empty @system.opened
  end
end
