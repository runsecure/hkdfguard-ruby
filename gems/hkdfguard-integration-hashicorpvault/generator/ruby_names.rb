# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      module Generator
        # Turning the spec's names and prose into Ruby identifiers, literals and comments.
        module RubyNames
          KEYWORDS = %w[
            BEGIN END __ENCODING__ __FILE__ __LINE__ alias and begin break case class def defined do else elsif end
            ensure false for if in module next nil not or redo rescue retry return self super then true undef unless
            until when while yield
          ].freeze

          module_function

          # name in PascalCase: split at anything but letters and digits, each part's first letter
          # capitalized - "kv-v2-read" is KvV2Read, as openapi-generator (and the .NET generator) names it.
          # What generator.json's include patterns are matched against.
          def pascal(name)
            result = name.split(/[^A-Za-z0-9]+/).reject(&:empty?).map { |part| part[0].upcase + part[1..] }.join
            return "Value" if result.empty?

            result.match?(/\A[A-Za-z]/) ? result : "_#{result}"
          end

          # name as a Ruby class name: pascal, with "N" before a leading digit, as a constant can't start with one.
          def constant(name) = pascal(name).sub(/\A_/, "N")

          # name in snake_case, for methods, attributes and file names: "kv-v2-read" is kv_v2_read,
          # "hcp_link_resource_ID" hcp_link_resource_id, "AReadResponse" a_read_response.
          def snake(name)
            words = name.gsub(/([A-Z]+)([A-Z][a-z])/, '\1_\2').gsub(/([a-z\d])([A-Z])/, '\1_\2')
            result = words.split(/[^A-Za-z0-9]+/).reject(&:empty?).join("_").downcase
            return "value" if result.empty?

            result.match?(/\A[a-z]/) ? result : "_#{result}"
          end

          # name as a local variable: snake, with "_parameter" after a keyword or one of taken's.
          def variable(name, taken = [])
            result = snake(name)
            result += "_parameter" while KEYWORDS.include?(result) || taken.include?(result)
            result
          end

          # value as a Ruby string literal.
          def literal(value) = value.dump

          # text for a comment: whitespace collapsed to single spaces.
          def comment(text) = text.gsub(/\s+/, " ").strip
        end
      end
    end
  end
end
