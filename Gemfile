# frozen_string_literal: true

source "https://rubygems.org"

# Every gem in this repository, from its own folder.
Dir[File.join(__dir__, "gems", "*", "*.gemspec")].each do |gemspec|
  gem File.basename(gemspec, ".gemspec"), path: File.dirname(gemspec)
end

group :development do
  gem "minitest", "~> 5.25"
  gem "rake", "~> 13.2"
  gem "rubocop", "~> 1.69", require: false
  gem "rubocop-minitest", "~> 0.36", require: false
  gem "simplecov", "~> 0.22", require: false
end
