# frozen_string_literal: true

# Checks the built gems before they are published:
#
#   bundle exec rake build                     # every gem into pkg/
#   ruby scripts/check_gems.rb pkg [--tag v1.0.0]
#
# Refuses to pass unless, for every gem in gems/:
#
# * pkg holds exactly one .gem for it, and nothing else, and that file holds the gem it is named for,
#   for the ruby platform;
# * every gem has the repository's VERSION, and with --tag that version is the tag without its "v";
# * every gem is MPL-2.0, carries the repository's LICENSE byte for byte, requires MFA to push, and
#   may be pushed to RubyGems.org only;
# * each dependency on a sibling gem is pinned to exactly this version, and names a gem being
#   published; every other runtime dependency is one THIRD_PARTY lists, with its requirement;
# * no gem builds an extension or installs an executable, and each loads from lib alone;
# * every gem installs files only under lib/hkdfguard/ (the hkdfguard meta-gem: lib/hkdfguard.rb
#   alone), each named by a clean relative path, ships no tests, and no two gems install the same file;
#   the files a gem holds are those its specification lists;
# * the hkdfguard meta-gem depends on the core gems.
#
# Standard library and RubyGems only, so it runs before anything is installed.

require "pathname"
require "rubygems/package"

ROOT = File.expand_path("..", __dir__)
CORE = %w[hkdfguard-abstractions hkdfguard-diagnostics hkdfguard-cryptoprovider-managed hkdfguard-dataencryptionkey
          hkdfguard-native-interop hkdfguard-native].freeze
PUSH_HOST = "https://rubygems.org"
# Every runtime dependency outside this repository any gem may have, with the requirement it must
# state. Adding one is a decision to review: it runs in every application that installs the gem.
THIRD_PARTY = {
  "aws-sdk-secretsmanager" => "~> 1.100", "fiddle" => ">= 1.1, < 2", "json" => ">= 2.7, < 4",
  "logger" => ">= 1.6, < 2", "openssl" => ">= 3.2, < 5", "opentelemetry-api" => "~> 1.4"
}.freeze

def gem_names = Dir[File.join(ROOT, "gems", "*", "*.gemspec")].map { |path| File.basename(path, ".gemspec") }.sort

def check(directory, tag)
  problems = []
  version = File.read(File.join(ROOT, "VERSION")).strip
  license = File.binread(File.join(ROOT, "LICENSE"))
  problems << "The tag #{tag} isn't v#{version}, the version in VERSION." if tag && tag != "v#{version}"

  expected = gem_names.to_h { |name| ["#{name}-#{version}.gem", name] }
  found = Dir.children(directory).sort
  (found - expected.keys).each { |file| problems << "#{directory} holds #{file}, which isn't a gem being published." }
  (expected.keys - found).each { |file| problems << "#{directory} has no #{file}." }

  packages = (expected.keys & found).to_h { |file| [Gem::Package.new(File.join(directory, file)), expected[file]] }
  packages.each do |package, name|
    problems.concat(check_identity(package.spec, name))
    problems.concat(check_gem(package.spec, package, version, license, expected.values))
  end
  problems + shared_files(packages.keys)
end

# The file named for name holds name, for the ruby platform: every check below is of spec.name.
def check_identity(spec, name)
  problems = []
  problems << "#{name}-#{spec.version}.gem holds #{spec.name}, not #{name}." unless spec.name == name
  problems << "#{name} is for platform #{spec.platform}, not ruby." unless spec.platform == Gem::Platform::RUBY
  problems
end

# A file two gems install would be overwritten by whichever is installed last, however its path is
# spelled.
def shared_files(packages)
  owners = Hash.new { |hash, key| hash[key] = [] }
  packages.each do |package|
    package.spec.files.map { |path| Pathname(path).cleanpath.to_s }.uniq.each do |path|
      owners[path] << package.spec.name if path.start_with?("lib/")
    end
  end
  owners.filter_map { |path, names| "#{path} is installed by #{names.join(' and ')}." if names.length > 1 }
end

def check_gem(spec, package, version, license, published)
  name = spec.name
  problems = []
  problems << "#{name} is version #{spec.version}, not #{version}." unless spec.version.to_s == version
  problems << "#{name} is licensed #{spec.licenses.inspect}, not MPL-2.0." unless spec.licenses == ["MPL-2.0"]
  problems << "#{name} doesn't require MFA to push." unless spec.metadata["rubygems_mfa_required"] == "true"
  unless spec.metadata["allowed_push_host"] == PUSH_HOST
    problems << "#{name} may be pushed to #{spec.metadata['allowed_push_host'].inspect}, not only #{PUSH_HOST}."
  end
  problems << "#{name}'s LICENSE isn't the repository's." unless contents(package, "LICENSE") == license
  spec.runtime_dependencies.each do |dependency|
    problems.concat(check_dependency(name, dependency, version, published))
  end
  problems.concat(check_loading(spec))
  problems.concat(check_files(spec))
  problems.concat(check_contents(spec, data_entries(package)))
  if name == "hkdfguard"
    missing = CORE - spec.runtime_dependencies.map(&:name)
    problems << "hkdfguard doesn't depend on #{missing.join(', ')}." unless missing.empty?
  end
  problems
end

def check_dependency(name, dependency, version, published)
  unless dependency.name.start_with?("hkdfguard")
    expected = THIRD_PARTY[dependency.name]
    return ["#{name} depends on #{dependency.name}, which THIRD_PARTY doesn't list."] if expected.nil?
    return [] if dependency.requirement == Gem::Requirement.new(*expected.split(", "))

    return ["#{name} depends on #{dependency.name} #{dependency.requirement}, not #{expected}."]
  end
  problems = []
  unless published.include?(dependency.name)
    problems << "#{name} depends on #{dependency.name}, which isn't being published."
  end
  unless dependency.requirement == Gem::Requirement.new("= #{version}")
    problems << "#{name} depends on #{dependency.name} #{dependency.requirement}, not = #{version}."
  end
  problems
end

# Nothing runs at install time, and nothing is put on the PATH or the load path but lib.
def check_loading(spec)
  problems = []
  problems << "#{spec.name} builds extensions: #{spec.extensions.join(', ')}." unless spec.extensions.empty?
  problems << "#{spec.name} installs executables: #{spec.executables.join(', ')}." unless spec.executables.empty?
  unless spec.require_paths == ["lib"]
    problems << "#{spec.name} loads from #{spec.require_paths.inspect}, not [\"lib\"]."
  end
  problems
end

# The files the gem holds are exactly those its specification lists, the ones checked above.
def check_contents(spec, entries)
  extra = entries - spec.files
  missing = spec.files - entries
  problems = extra.map { |path| "#{spec.name} holds #{path}, which its specification doesn't list." }
  problems + missing.map { |path| "#{spec.name}'s specification lists #{path}, which it doesn't hold." }
end

# RubyGems installs lib/hkdfguard/../x.rb as lib/x.rb, so a path is checked only once it is already
# clean: relative, with no "." or ".." part and no empty one.
def check_files(spec)
  spec.files.filter_map do |path|
    next "#{spec.name} ships #{path}, which isn't a clean relative path." unless clean_path?(path)

    allowed = if spec.name == "hkdfguard" then path == "lib/hkdfguard.rb"
              else path.start_with?("lib/hkdfguard/") && path.end_with?(".rb")
              end
    next if allowed || %w[LICENSE README.md].include?(path)

    "#{spec.name} ships #{path}, outside lib/hkdfguard/."
  end
end

def clean_path?(path)
  Pathname(path).relative? && path == Pathname(path).cleanpath.to_s && !path.split("/").include?("..")
end

def contents(package, path)
  each_data_entry(package) { |file| return file.read if file.full_name == path }
  nil
end

# The names of the entries in the gem's data.tar.gz: the files it installs.
def data_entries(package) = [].tap { |names| each_data_entry(package) { |file| names << file.full_name } }

def each_data_entry(package, &)
  File.open(package.gem.path, "rb") do |io|
    Gem::Package::TarReader.new(io).each do |entry|
      next unless entry.full_name == "data.tar.gz"

      Zlib::GzipReader.wrap(entry) { |gzip| Gem::Package::TarReader.new(gzip).each(&) }
    end
  end
end

if $PROGRAM_NAME == __FILE__
  directory = ARGV.shift or abort("usage: ruby scripts/check_gems.rb DIRECTORY [--tag vX.Y.Z]")
  tag = ARGV.shift == "--tag" ? ARGV.shift : nil
  problems = check(directory, tag)
  abort(problems.map { |problem| "FAIL #{problem}" }.join("\n")) unless problems.empty?

  puts "#{gem_names.length} gems checked: #{gem_names.join(', ')}"
end
