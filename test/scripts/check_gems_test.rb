# frozen_string_literal: true

require_relative "test_helper"
load File.join(REPO, "scripts", "check_gems.rb")
require File.join(REPO, "gemspec_helper")

class CheckGemsTest < Minitest::Test
  include ScriptTest

  LICENSE = File.read(File.join(REPO, "LICENSE"))

  def setup = @dir = Dir.mktmpdir
  def teardown = FileUtils.rm_rf(@dir)

  # The problems with a gem that passes, adjusted by the block, holding extra files too.
  def problems(extra = {}, &adjust)
    files = { "lib/hkdfguard/x.rb" => "", "LICENSE" => LICENSE }.merge(extra)
    path = build_gem(@dir, "hkdfguard-x", files: files) do |spec|
      spec.licenses = ["MPL-2.0"]
      spec.metadata = { "rubygems_mfa_required" => "true", "allowed_push_host" => "https://rubygems.org" }
      spec.add_dependency "json", ">= 2.7", "< 4"
      adjust&.call(spec)
    end
    package = Gem::Package.new(path)
    check_gem(package.spec, package, "1.0.0", LICENSE, %w[hkdfguard-x hkdfguard-y])
  end

  def test_a_gem_as_the_release_builds_it_passes
    assert_empty problems
  end

  def test_an_extension_an_executable_or_another_load_path_is_refused
    extension = problems("ext/x/extconf.rb" => "") { |spec| spec.extensions = ["ext/x/extconf.rb"] }

    assert_equal "hkdfguard-x builds extensions: ext/x/extconf.rb.", extension.first
    assert_includes extension, "hkdfguard-x ships ext/x/extconf.rb, outside lib/hkdfguard/."
    executable = problems("bin/x" => "") { |spec| spec.executables = ["x"] }

    assert_equal "hkdfguard-x installs executables: x.", executable.first
    assert_equal(["hkdfguard-x loads from [\"lib\", \"vendor\"], not [\"lib\"]."],
                 problems { |spec| spec.require_paths = %w[lib vendor] })
  end

  def test_a_third_party_dependency_must_be_listed_with_its_requirement
    assert_equal(["hkdfguard-x depends on rest-client, which THIRD_PARTY doesn't list."],
                 problems { |spec| spec.add_dependency "rest-client" })
    assert_equal(["hkdfguard-x depends on fiddle >= 1.1, not >= 1.1, < 2."],
                 problems { |spec| spec.add_dependency "fiddle", ">= 1.1" })
  end

  def test_a_sibling_dependency_must_be_published_and_pinned
    assert_equal(["hkdfguard-x depends on hkdfguard-z, which isn't being published."],
                 problems { |spec| spec.add_dependency "hkdfguard-z", "= 1.0.0" })
    assert_equal(["hkdfguard-x depends on hkdfguard-y >= 1.0.0, not = 1.0.0."],
                 problems { |spec| spec.add_dependency "hkdfguard-y", ">= 1.0.0" })
  end

  def test_the_push_host_must_be_rubygems_only
    assert_equal(["hkdfguard-x may be pushed to nil, not only https://rubygems.org."],
                 problems { |spec| spec.metadata.delete("allowed_push_host") })
  end

  def test_a_gem_must_hold_exactly_the_files_its_specification_lists
    spec = Gem::Specification.new { |s| s.name = "hkdfguard-x" }.tap { |s| s.files = %w[lib/hkdfguard/x.rb LICENSE] }

    assert_empty check_contents(spec, %w[LICENSE lib/hkdfguard/x.rb])
    assert_equal ["hkdfguard-x holds lib/evil.rb, which its specification doesn't list.",
                  "hkdfguard-x's specification lists LICENSE, which it doesn't hold."],
                 check_contents(spec, %w[lib/hkdfguard/x.rb lib/evil.rb])
  end

  def test_the_repositorys_gemspecs_list_only_what_git_tracks
    files = HkdfGuardGemspec.files(File.join(REPO, "gems", "hkdfguard-abstractions"))

    assert_includes files, "lib/hkdfguard/abstractions.rb"
    assert_includes files, "LICENSE"
    assert(files.all? { |path| path.end_with?(".rb") || %w[LICENSE README.md].include?(path) })
    assert_raises(RuntimeError) { HkdfGuardGemspec.files(Dir.tmpdir) }
  end
end
