# frozen_string_literal: true

# Pushes the checked gems in a directory to RubyGems.org, each after the sibling gems it depends on,
# so no published gem ever depends on a version that isn't there yet:
#
#   ruby scripts/push_gems.rb pkg
#
# Credentials come from the environment (GEM_HOST_API_KEY, as rubygems/configure-rubygems-credentials
# sets it). A version already on RubyGems.org is skipped, so a run that stopped part way can be run
# again: a version can be yanked, never replaced. It is skipped only when RubyGems.org serves the same
# bytes (by SHA-256); otherwise it is a failure, since the release's files would describe a gem other
# than the one gem install fetches. A gem whose dependency failed to push is held back.
#
#   ruby scripts/push_gems.rb --check-published pkg
#
# pushes nothing: it fails if any gem's version is already on RubyGems.org with other bytes, so a
# release can stop before it publishes anything.

require "English"
require "digest"
require "json"
require "net/http"
require "rubygems/package"

VERSIONS_API = "https://rubygems.org/api/v1/versions/%s.json"

# [path, sibling dependencies] for each gem in directory, each after its hkdfguard dependencies.
def push_order(directory)
  specs = Dir[File.join(directory, "*.gem")].to_h do |path|
    spec = Gem::Package.new(path).spec
    [spec.name, [path, spec.runtime_dependencies.map(&:name)]]
  end
  ordered = []
  visit = lambda do |name, path = []|
    raise "A dependency cycle: #{(path + [name]).join(' -> ')}" if path.include?(name)
    return if ordered.include?(name)

    (specs[name][1] & specs.keys).sort.each { |dependency| visit.call(dependency, path + [name]) }
    ordered << name
  end
  specs.keys.sort.each { |name| visit.call(name) }
  ordered.map { |name| [name, specs[name][0], specs[name][1] & specs.keys] }
end

# The versions RubyGems.org lists for name (its versions API: an Array of Hashes with "number",
# "platform" and "sha"), or [] for a gem it has never heard of.
def published_versions(name)
  response = Net::HTTP.get_response(URI(format(VERSIONS_API, name)))
  return [] if response.is_a?(Net::HTTPNotFound)
  raise "RubyGems.org answered #{response.code} for #{name}'s versions." unless response.is_a?(Net::HTTPSuccess)

  JSON.parse(response.body)
end

# The SHA-256 RubyGems.org serves for the gem at path's name and version (ruby platform), or nil when
# it has none.
def published_sha(path, versions: method(:published_versions))
  spec = Gem::Package.new(path).spec
  entry = versions.call(spec.name).find do |version|
    version["number"] == spec.version.to_s && version.fetch("platform", "ruby") == "ruby"
  end
  entry&.fetch("sha", nil)
end

# Why the gem at path can't be published as it is: its version is on RubyGems.org with other bytes.
def published_mismatch(path, versions: method(:published_versions))
  served = published_sha(path, versions: versions)
  local = Digest::SHA256.file(path).hexdigest
  return nil if served.nil? || served == local

  "#{File.basename(path)} is already on RubyGems.org as other bytes (SHA-256 #{served}, not #{local})."
end

def gem_push(path)
  [IO.popen([Gem.ruby, "-S", "gem", "push", path], err: %i[child out], &:read), $CHILD_STATUS.success?]
end

# :pushed, :already (on RubyGems.org with the same bytes) or :failed.
def push(path, runner: method(:gem_push), versions: method(:published_versions))
  output, success = runner.call(path)
  return :pushed if success

  if output.include?("Repushing of gem versions is not allowed")
    served = published_sha(path, versions: versions)
    local = Digest::SHA256.file(path).hexdigest
    return :already if served == local

    warn "#{File.basename(path)}: RubyGems.org refused a repush, but serves " \
         "#{served ? "SHA-256 #{served}" : 'no such version'}, not #{local}."
    return :failed
  end
  warn output
  :failed
end

# Pushes each gem in order; returns the names not pushed (failed, or held back behind one that failed).
def push_all(directory, **)
  missing = []
  push_order(directory).each do |name, path, dependencies|
    held = dependencies & missing
    result = held.empty? ? push(path, **) : :held
    puts "#{File.basename(path)}: #{describe(result, held)}"
    missing << name if %i[failed held].include?(result)
  end
  missing
end

# The problems with publishing directory's gems: each one already on RubyGems.org with other bytes.
def check_published(directory, versions: method(:published_versions))
  Dir[File.join(directory, "*.gem")].filter_map { |path| published_mismatch(path, versions: versions) }
end

def describe(result, held)
  case result
  when :already then "already on RubyGems.org, the same bytes"
  when :held then "held back: #{held.join(', ')} wasn't pushed"
  else result.to_s
  end
end

if $PROGRAM_NAME == __FILE__
  check = ARGV.delete("--check-published")
  directory = ARGV.shift or abort("usage: ruby scripts/push_gems.rb [--check-published] DIRECTORY")
  if check
    problems = check_published(directory)
    abort(problems.map { |problem| "FAIL #{problem}" }.join("\n")) unless problems.empty?
    puts "No gem in #{directory} is on RubyGems.org as other bytes."
  else
    missing = push_all(directory)
    abort("Not pushed: #{missing.join(', ')}") unless missing.empty?
  end
end
