# frozen_string_literal: true

# Pushes the checked gems in a directory to RubyGems.org, each after the sibling gems it depends on,
# so no published gem ever depends on a version that isn't there yet:
#
#   ruby scripts/push_gems.rb pkg
#
# Credentials come from the environment (GEM_HOST_API_KEY, as rubygems/configure-rubygems-credentials
# sets it). A version already on RubyGems.org is skipped, so a run that stopped part way can be run
# again: a version can be yanked, never replaced. A gem whose dependency failed to push is held back.

require "English"
require "rubygems/package"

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

def push(path)
  output = IO.popen([Gem.ruby, "-S", "gem", "push", path], err: %i[child out], &:read)
  return :pushed if $CHILD_STATUS.success?
  return :already if output.include?("Repushing of gem versions is not allowed")

  warn output
  :failed
end

# Pushes each gem in order; returns the names not pushed (failed, or held back behind one that failed).
def push_all(directory)
  missing = []
  push_order(directory).each do |name, path, dependencies|
    held = dependencies & missing
    result = held.empty? ? push(path) : :held
    puts "#{File.basename(path)}: #{describe(result, held)}"
    missing << name if %i[failed held].include?(result)
  end
  missing
end

def describe(result, held)
  case result
  when :already then "already on RubyGems.org"
  when :held then "held back: #{held.join(', ')} wasn't pushed"
  else result.to_s
  end
end

if $PROGRAM_NAME == __FILE__
  directory = ARGV.shift or abort("usage: ruby scripts/push_gems.rb DIRECTORY")
  missing = push_all(directory)
  abort("Not pushed: #{missing.join(', ')}") unless missing.empty?
end
