# frozen_string_literal: true

require "fileutils"
require "rbconfig"

GEMS = Dir[File.join(__dir__, "gems", "*")].select { |dir| File.directory?(dir) }.sort

# Each gem's tests run in a process of their own, and measure coverage of that gem only - as each
# .NET library is measured by its own test project.
def run_gem_tests(dir, coverage:)
  files = Dir[File.join(dir, "test", "**", "*_test.rb")]
  return true if files.empty?

  env = { "HKDFGUARD_GEM_DIR" => dir, "HKDFGUARD_COVERAGE" => coverage ? "1" : nil }
  script = files.map { |file| "require #{file.dump}" }.join(";")
  system(env, RbConfig.ruby, "-w", "-I", File.join(dir, "lib"), "-I", File.join(dir, "test"), "-e", script)
end

# The release scripts' tests (scripts/), in a process of their own.
def run_script_tests
  script = Dir[File.join(__dir__, "test", "scripts", "*_test.rb")].map { |file| "require #{file.dump}" }.join(";")
  system(RbConfig.ruby, "-w", "-e", script)
end

namespace :test do
  desc "Run the release scripts' tests"
  task(:scripts) { abort("The release scripts' tests failed") unless run_script_tests }

  GEMS.each do |dir|
    name = File.basename(dir).delete_prefix("hkdfguard-")
    desc "Run the tests of #{File.basename(dir)}"
    task(name) { abort("#{File.basename(dir)} failed") unless run_gem_tests(dir, coverage: false) }
  end
end

desc "Run every gem's tests, and the release scripts'"
task :test do
  failed = GEMS.reject { |dir| run_gem_tests(dir, coverage: false) }.map { |d| File.basename(d) }
  failed << "scripts" unless run_script_tests
  abort("Failed: #{failed.join(', ')}") unless failed.empty?
end

desc "Run every gem's tests, each measured for full line and branch coverage of its own code"
task :coverage do
  failed = GEMS.reject { |dir| run_gem_tests(dir, coverage: true) }
  abort("Failed: #{failed.map { |d| File.basename(d) }.join(', ')}") unless failed.empty?
end

desc "Check every gem's LICENSE is the repository's"
task :licenses do
  license = File.binread(File.join(__dir__, "LICENSE"))
  bad = GEMS.reject do |dir|
    File.exist?(File.join(dir, "LICENSE")) && File.binread(File.join(dir, "LICENSE")) == license
  end
  abort("LICENSE missing or different in: #{bad.map { |d| File.basename(d) }.join(', ')}") unless bad.empty?
end

PKG = File.join(__dir__, "pkg")

# The time every file in a gem is stamped with: SOURCE_DATE_EPOCH when set, else the last commit's
# time, so the same commit builds the same bytes.
def source_date_epoch
  ENV.fetch("SOURCE_DATE_EPOCH") do
    stamp = IO.popen(["git", "-C", __dir__, "log", "-1", "--format=%ct"], &:read).strip
    stamp.empty? ? nil : stamp
  end
end

desc "Build every gem into pkg/, reproducibly (SOURCE_DATE_EPOCH, or the last commit's time)"
task :build do
  FileUtils.rm_rf(PKG)
  FileUtils.mkdir_p(PKG)
  env = { "SOURCE_DATE_EPOCH" => source_date_epoch }
  GEMS.each do |dir|
    gemspec = Dir[File.join(dir, "*.gemspec")].first
    output = File.join(PKG, "#{File.basename(gemspec, '.gemspec')}-#{File.read('VERSION').strip}.gem")
    ok = system(env, Gem.ruby, "-S", "gem", "build", File.basename(gemspec), "--output", output, "--quiet",
                chdir: dir)
    abort("Building #{File.basename(dir)} failed") unless ok
  end
end

desc "Check the gems in pkg/ before publishing them (TAG=vX.Y.Z also checks the version against it)"
task "build:check" do
  args = [File.join(__dir__, "scripts", "check_gems.rb"), PKG]
  args += ["--tag", ENV["TAG"]] if ENV["TAG"]
  abort("The gems in pkg/ failed their checks") unless system(Gem.ruby, *args)
end

namespace :vault do
  desc "Regenerate hkdfguard-integration-hashicorpvault's typed API from its copy of Vault's OpenAPI document"
  task :generate do
    ruby File.join(__dir__, "gems", "hkdfguard-integration-hashicorpvault", "generator", "generate.rb")
  end
end

task default: %i[licenses test]
