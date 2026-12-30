# frozen_string_literal: true

require "minitest/autorun"
require "rubygems/package"
require "tmpdir"

REPO = File.expand_path("../..", __dir__)

module ScriptTest
  # Builds a gem in directory from a specification the block adjusts, with files (path => text)
  # written under a scratch folder first; returns the .gem's path.
  def build_gem(directory, name, version = "1.0.0", files: { "lib/hkdfguard/x.rb" => "" })
    Dir.mktmpdir do |source|
      files.each do |path, text|
        FileUtils.mkdir_p(File.join(source, File.dirname(path)))
        File.binwrite(File.join(source, path), text) # as given: text mode on Windows would add CRs
      end
      spec = Gem::Specification.new do |s|
        s.name = name
        s.version = version
        s.summary = "test"
        s.authors = ["test"]
        s.files = files.keys
      end
      yield spec if block_given?
      Dir.chdir(source) { Gem::Package.build(spec, true) }
      FileUtils.mv(File.join(source, spec.file_name), directory)
      File.join(directory, spec.file_name)
    end
  end
end
