# frozen_string_literal: true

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

namespace :test do
  GEMS.each do |dir|
    name = File.basename(dir).delete_prefix("hkdfguard-")
    desc "Run the tests of #{File.basename(dir)}"
    task(name) { abort("#{File.basename(dir)} failed") unless run_gem_tests(dir, coverage: false) }
  end
end

desc "Run every gem's tests"
task :test do
  failed = GEMS.reject { |dir| run_gem_tests(dir, coverage: false) }
  abort("Failed: #{failed.map { |d| File.basename(d) }.join(', ')}") unless failed.empty?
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

namespace :vault do
  desc "Regenerate hkdfguard-integration-hashicorpvault's typed API from its copy of Vault's OpenAPI document"
  task :generate do
    ruby File.join(__dir__, "gems", "hkdfguard-integration-hashicorpvault", "generator", "generate.rb")
  end
end

task default: %i[licenses test]
