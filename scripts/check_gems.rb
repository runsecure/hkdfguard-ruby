# frozen_string_literal: true

# Checks the built gems before they are published:
#
#   bundle exec rake build                     # every gem into pkg/
#   ruby scripts/check_gems.rb pkg [--tag v1.0.0]
#
# Refuses to pass unless, for every gem in gems/:
#
# * pkg holds exactly one .gem for it, and nothing else;
# * every gem has the repository's VERSION, and with --tag that version is the tag without its "v";
# * every gem is MPL-2.0, carries the repository's LICENSE byte for byte, and requires MFA to push;
# * each dependency on a sibling gem is pinned to exactly this version, and names a gem being
#   published;
# * every gem installs files only under lib/hkdfguard/ (the hkdfguard meta-gem: lib/hkdfguard.rb
#   alone), ships no tests, and no two gems install the same file;
# * the hkdfguard meta-gem depends on the core gems.
#
# Standard library and RubyGems only, so it runs before anything is installed.

require "rubygems/package"

ROOT = File.expand_path("..", __dir__)
CORE = %w[hkdfguard-abstractions hkdfguard-diagnostics hkdfguard-cryptoprovider-managed hkdfguard-dataencryptionkey
          hkdfguard-native-interop hkdfguard-native].freeze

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

  packages = (expected.keys & found).map { |file| Gem::Package.new(File.join(directory, file)) }
  packages.each { |package| problems.concat(check_gem(package.spec, package, version, license, expected.values)) }
  problems + shared_files(packages)
end

# A file two gems install would be overwritten by whichever is installed last.
def shared_files(packages)
  owners = Hash.new { |hash, key| hash[key] = [] }
  packages.each do |package|
    package.spec.files.each { |path| owners[path] << package.spec.name if path.start_with?("lib/") }
  end
  owners.filter_map { |path, names| "#{path} is installed by #{names.join(' and ')}." if names.length > 1 }
end

def check_gem(spec, package, version, license, published)
  name = spec.name
  problems = []
  problems << "#{name} is version #{spec.version}, not #{version}." unless spec.version.to_s == version
  problems << "#{name} is licensed #{spec.licenses.inspect}, not MPL-2.0." unless spec.licenses == ["MPL-2.0"]
  problems << "#{name} doesn't require MFA to push." unless spec.metadata["rubygems_mfa_required"] == "true"
  problems << "#{name}'s LICENSE isn't the repository's." unless contents(package, "LICENSE") == license
  spec.runtime_dependencies.each do |dependency|
    next unless dependency.name.start_with?("hkdfguard")

    unless published.include?(dependency.name)
      problems << "#{name} depends on #{dependency.name}, which isn't being published."
    end
    unless dependency.requirement == Gem::Requirement.new("= #{version}")
      problems << "#{name} depends on #{dependency.name} #{dependency.requirement}, not = #{version}."
    end
  end
  problems.concat(check_files(spec))
  if name == "hkdfguard"
    missing = CORE - spec.runtime_dependencies.map(&:name)
    problems << "hkdfguard doesn't depend on #{missing.join(', ')}." unless missing.empty?
  end
  problems
end

def check_files(spec)
  spec.files.filter_map do |path|
    allowed = if spec.name == "hkdfguard" then path == "lib/hkdfguard.rb"
              else path.start_with?("lib/hkdfguard/") && path.end_with?(".rb")
              end
    next if allowed || %w[LICENSE README.md].include?(path)

    "#{spec.name} ships #{path}, outside lib/hkdfguard/."
  end
end

def contents(package, path)
  File.open(package.gem.path, "rb") do |io|
    Gem::Package::TarReader.new(io).each do |entry|
      next unless entry.full_name == "data.tar.gz"

      Zlib::GzipReader.wrap(entry) do |gzip|
        Gem::Package::TarReader.new(gzip).each { |file| return file.read if file.full_name == path }
      end
    end
  end
  nil
end

if $PROGRAM_NAME == __FILE__
  directory = ARGV.shift or abort("usage: ruby scripts/check_gems.rb DIRECTORY [--tag vX.Y.Z]")
  tag = ARGV.shift == "--tag" ? ARGV.shift : nil
  problems = check(directory, tag)
  abort(problems.map { |problem| "FAIL #{problem}" }.join("\n")) unless problems.empty?

  puts "#{gem_names.length} gems checked: #{gem_names.join(', ')}"
end
