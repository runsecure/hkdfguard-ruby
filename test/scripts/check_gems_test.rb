# frozen_string_literal: true

require_relative "test_helper"
require "minitest/mock"
load File.join(REPO, "scripts", "check_gems.rb")
require File.join(REPO, "gemspec_helper")

class CheckGemsTest < Minitest::Test
  include ScriptTest

  # Bytes, as check_gems reads it: text mode on Windows would turn a CRLF checkout's line endings into LF.
  LICENSE = File.binread(File.join(REPO, "LICENSE"))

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

  def test_a_path_that_isnt_already_clean_is_refused
    assert_equal(["hkdfguard-x ships lib/hkdfguard/../rubygems_plugin.rb, which isn't a clean relative path."],
                 problems("lib/hkdfguard/../rubygems_plugin.rb" => ""))
    assert_equal(["hkdfguard-x ships lib/hkdfguard/./y.rb, which isn't a clean relative path."],
                 problems("lib/hkdfguard/./y.rb" => ""))
    spec = Gem::Specification.new { |s| s.name = "hkdfguard-x" }
    spec.files = %w[../lib/hkdfguard/y.rb /lib/hkdfguard/y.rb lib//hkdfguard/y.rb lib/hkdfguard/y.rb]

    assert_equal(%w[../lib/hkdfguard/y.rb /lib/hkdfguard/y.rb lib//hkdfguard/y.rb].map do |path|
      "hkdfguard-x ships #{path}, which isn't a clean relative path."
    end, check_files(spec))
  end

  def test_two_spellings_of_one_path_are_one_file
    packages = [%w[hkdfguard-x lib/hkdfguard/y.rb], %w[hkdfguard-z lib/hkdfguard/./y.rb]].map do |name, path|
      Gem::Package.new(build_gem(@dir, name, files: { path => "" }))
    end

    assert_equal ["lib/hkdfguard/y.rb is installed by hkdfguard-x and hkdfguard-z."], shared_files(packages)
  end

  def test_a_gem_must_be_the_gem_its_file_stands_for_on_the_ruby_platform
    assert_empty check_identity(Gem::Package.new(build_gem(@dir, "hkdfguard-x")).spec, "hkdfguard-x")
    other = Gem::Package.new(build_gem(@dir, "hkdfguard-other")).spec

    assert_equal ["hkdfguard-x-1.0.0.gem holds hkdfguard-other, not hkdfguard-x."],
                 check_identity(other, "hkdfguard-x")
    linux = Gem::Package.new(build_gem(@dir, "hkdfguard-x") { |s| s.platform = "x86_64-linux" }).spec

    assert_equal ["hkdfguard-x is for platform x86_64-linux, not ruby."], check_identity(linux, "hkdfguard-x")
  end

  def test_check_reports_a_gem_whose_file_is_named_for_another
    version = File.read(File.join(REPO, "VERSION")).strip
    pkg = Dir.mktmpdir
    path = build_gem(@dir, "hkdfguard-other", version) { |s| s.platform = "x86_64-linux" }
    FileUtils.mv(path, File.join(pkg, "hkdfguard-x-#{version}.gem"))
    problems = stub(:gem_names, ["hkdfguard-x"]) { check(pkg, nil) }

    assert_includes problems, "hkdfguard-x-#{version}.gem holds hkdfguard-other, not hkdfguard-x."
    assert_includes problems, "hkdfguard-x is for platform x86_64-linux, not ruby."
  ensure
    FileUtils.rm_rf(pkg)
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
