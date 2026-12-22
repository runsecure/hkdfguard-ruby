# frozen_string_literal: true

# Settings every gem in this repository shares. Each gemspec calls HkdfGuardGemspec.configure.
module HkdfGuardGemspec
  ROOT = __dir__
  VERSION = File.read(File.join(ROOT, "VERSION")).strip

  def self.configure(spec, gem_dir:, summary:, description:)
    gem_dir = File.expand_path(gem_dir)
    spec.name = File.basename(gem_dir)
    spec.version = VERSION
    spec.authors = ["Torin Blair"]
    spec.license = "MPL-2.0"
    spec.summary = summary
    spec.description = description
    spec.homepage = "https://github.com/runsecure/hkdfguard-ruby"
    spec.required_ruby_version = ">= 3.3"
    spec.files = files(gem_dir)
    spec.require_paths = ["lib"]
    spec.metadata = {
      "source_code_uri" => "https://github.com/runsecure/hkdfguard-ruby/tree/main/gems/#{spec.name}",
      "rubygems_mfa_required" => "true",
      "allowed_push_host" => "https://rubygems.org"
    }
  end

  # The gem's files git tracks: its lib/**/*.rb, LICENSE and README.md. Never what merely sits in the
  # working tree, so an untracked file can't ship. Outside a git checkout there is nothing to build.
  def self.files(gem_dir)
    listed = IO.popen(["git", "-C", gem_dir, "ls-files", "-z", "--", "lib", "LICENSE", "README.md"],
                      err: File::NULL, &:read)
    raise "#{gem_dir} isn't in a git checkout, so its files can't be listed." unless $?.success? # rubocop:disable Style/SpecialGlobalVars

    listed.split("\0").select { |path| %w[LICENSE README.md].include?(path) || path.end_with?(".rb") }.sort
  end
end
