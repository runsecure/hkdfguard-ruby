# frozen_string_literal: true

require "fileutils"
require_relative "vault_client_generator"

module HkdfGuard
  module Integration
    module HashiCorpVault
      module Generator
        # The generator's command line: [--spec <openapi.json>] [--settings <generator.json>]
        # [--output <directory>]. The spec defaults to the openapi.json beside this file, the output to the
        # gem's lib/hkdfguard/integration/hashicorp_vault/generated, and the settings to generator.json
        # beside the spec, if there is one (see VaultClientGenerator). Files are only rewritten when they
        # change, and .rb files the spec no longer produces are deleted.
        module Command
          # The settings file looked for beside the spec.
          SETTINGS_FILE_NAME = "generator.json"
          DEFAULT_SPEC = File.join(__dir__, "openapi.json")
          DEFAULT_OUTPUT = File.expand_path("../lib/hkdfguard/integration/hashicorp_vault/generated", __dir__)
          OPTIONS = { "--spec" => :spec, "--settings" => :settings, "--output" => :output }.freeze
          USAGE = "Usage: [--spec <openapi.json>] [--settings <generator.json>] [--output <directory>]"

          module_function

          # Returns 0 on success, 2 for bad arguments.
          def run(args, output: $stdout, error: $stderr)
            settings, bad = parse(args)
            if bad
              error.puts "Unknown argument '#{bad}'. #{USAGE}"
              return 2
            end

            spec = settings.fetch(:spec, DEFAULT_SPEC)
            directory = settings.fetch(:output, DEFAULT_OUTPUT)
            settings_file = settings.fetch(:settings) do
              File.join(File.dirname(File.expand_path(spec)), SETTINGS_FILE_NAME)
            end
            has_settings = File.exist?(settings_file)
            files = VaultClientGenerator.generate(File.read(spec), has_settings ? File.read(settings_file) : nil)
            written = write(files, directory)
            deleted = delete_stale(files, directory)
            from = has_settings ? "#{spec} with #{settings_file}" : spec
            output.puts "#{files.size} files from #{from}: #{written} written, #{files.size - written} unchanged, " \
                        "#{deleted} stale deleted, in #{directory}."
            0
          end

          # The arguments as settings, and the first that isn't a known option followed by its value.
          def parse(args)
            settings = {}
            index = 0
            while index < args.size
              key = OPTIONS[args[index]]
              return [settings, args[index]] if key.nil? || index + 1 >= args.size

              settings[key] = args[index + 1]
              index += 2
            end
            [settings, nil]
          end

          def write(files, directory)
            files.count do |relative, content|
              path = File.join(directory, relative)
              next false if File.exist?(path) && File.read(path, encoding: "UTF-8") == content

              FileUtils.mkdir_p(File.dirname(path))
              File.write(path, content, encoding: "UTF-8")
              true
            end
          end

          def delete_stale(files, directory)
            expected = files.keys.to_h { |relative| [File.expand_path(File.join(directory, relative)), true] }
            stale = Dir[File.join(directory, "**", "*.rb")].reject { |path| expected[File.expand_path(path)] }
            stale.each { |path| File.delete(path) }
            stale.size
          end
        end
      end
    end
  end
end
