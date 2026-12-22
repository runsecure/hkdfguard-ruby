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
    spec.files = Dir.chdir(gem_dir) { Dir["lib/**/*.rb", "LICENSE", "README.md"].sort }
    spec.require_paths = ["lib"]
    spec.metadata = {
      "source_code_uri" => "https://github.com/runsecure/hkdfguard-ruby/tree/main/gems/#{spec.name}",
      "rubygems_mfa_required" => "true"
    }
  end
end
