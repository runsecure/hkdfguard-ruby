# frozen_string_literal: true

require_relative "test_helper"
load File.join(REPO, "scripts", "push_gems.rb")

class PushGemsTest < Minitest::Test
  include ScriptTest

  REPUSH = "Repushing of gem versions is not allowed.\nPlease bump the version number."

  def setup = @dir = Dir.mktmpdir
  def teardown = FileUtils.rm_rf(@dir)

  def served(path, sha = Digest::SHA256.file(path).hexdigest, number: "1.0.0", platform: "ruby")
    ->(_) { [{ "number" => "0.9.0", "sha" => "old" }, { "number" => number, "platform" => platform, "sha" => sha }] }
  end

  def runner(output, success) = ->(_) { [output, success] }

  def test_a_push_that_succeeds_is_pushed
    path = build_gem(@dir, "hkdfguard-a")

    assert_equal :pushed, push(path, runner: runner("Successfully registered", true), versions: ->(_) { flunk })
  end

  def test_an_already_pushed_version_is_skipped_only_when_rubygems_serves_the_same_bytes
    path = build_gem(@dir, "hkdfguard-a")

    assert_equal :already, push(path, runner: runner(REPUSH, false), versions: served(path))
    _, errors = capture_io do
      assert_equal :failed, push(path, runner: runner(REPUSH, false), versions: served(path, "f" * 64))
    end

    assert_match(/refused a repush, but serves SHA-256 f{64}, not \h{64}/, errors)
    _, errors = capture_io do
      assert_equal :failed, push(path, runner: runner(REPUSH, false), versions: served(path, number: "2.0.0"))
    end

    assert_match(/serves no such version/, errors)
    _, errors = capture_io do
      assert_equal :failed, push(path, runner: runner(REPUSH, false), versions: served(path, platform: "java"))
    end

    assert_match(/serves no such version/, errors)
  end

  def test_any_other_failure_is_failed_and_shown
    path = build_gem(@dir, "hkdfguard-a")
    _, errors = capture_io do
      assert_equal :failed, push(path, runner: runner("Access Denied", false), versions: ->(_) { flunk })
    end

    assert_match(/Access Denied/, errors)
  end

  def test_a_gem_is_pushed_after_its_dependencies_and_held_back_when_one_fails
    build_gem(@dir, "hkdfguard-b") { |s| s.add_dependency "hkdfguard-a", "= 1.0.0" }
    build_gem(@dir, "hkdfguard-a")
    build_gem(@dir, "hkdfguard-c")
    pushed = []
    run = lambda do |path|
      pushed << File.basename(path)
      path.include?("hkdfguard-a") ? ["boom", false] : ["ok", true]
    end
    out, = capture_io { assert_equal %w[hkdfguard-a hkdfguard-b], push_all(@dir, runner: run, versions: ->(_) { [] }) }

    assert_equal %w[hkdfguard-a-1.0.0.gem hkdfguard-c-1.0.0.gem], pushed
    assert_match(/hkdfguard-b-1.0.0.gem: held back: hkdfguard-a wasn't pushed/, out)
  end

  def test_check_published_finds_a_version_on_rubygems_as_other_bytes
    same = build_gem(@dir, "hkdfguard-a")
    build_gem(@dir, "hkdfguard-b")
    versions = lambda do |name|
      case name
      when "hkdfguard-a" then served(same).call(name)
      else [{ "number" => "1.0.0", "platform" => "ruby", "sha" => "0" * 64 }]
      end
    end

    assert_equal ["hkdfguard-b-1.0.0.gem is already on RubyGems.org as other bytes (SHA-256 #{'0' * 64}, not " \
                  "#{Digest::SHA256.file(File.join(@dir, 'hkdfguard-b-1.0.0.gem')).hexdigest})."],
                 check_published(@dir, versions: versions)
    assert_empty check_published(@dir, versions: ->(_) { [] })
  end

  # The version is there, but nothing says it is these bytes: fail, as the push does.
  def test_check_published_fails_a_listed_version_with_no_ruby_platform_digest
    path = build_gem(@dir, "hkdfguard-a")

    assert_equal ["hkdfguard-a-1.0.0.gem's version is listed on RubyGems.org with no SHA-256 for the ruby " \
                  "platform (listed: java), so its bytes can't be compared."],
                 check_published(@dir, versions: served(path, platform: "java"))
    assert_equal ["hkdfguard-a-1.0.0.gem's version is listed on RubyGems.org with no SHA-256 for the ruby " \
                  "platform (listed: ruby), so its bytes can't be compared."],
                 check_published(@dir, versions: served(path, nil))
    assert_empty check_published(@dir, versions: served(path, number: "2.0.0"))
  end
end
