# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      module Generator
        # Writes one schema's VaultModel.
        module ModelWriter
          # Names a model's attributes can't take, being VaultModel's or Object's own methods.
          RESERVED_ATTRIBUTES = %w[
            class clone display dup extra fields freeze hash initialize inspect itself method methods object_id send
            tap then to_h to_json to_s
          ].freeze

          module_function

          def file(spec, name, sent_by, returned_by)
            schema = spec.schemas.fetch(name)
            raise Error, "Schema #{name} isn't an object; only object schemas are handled." unless object?(schema)

            # Sent, it's written: its required members must be given. Returned, it's read, and nothing is
            # relied on being there.
            request = !sent_by.empty? || (returned_by.empty? && name.end_with?("Request"))
            required = request ? schema.fetch("required", []) : []
            VaultClientGenerator.source(spec, <<~RUBY)
                    module Schema
                      # #{summary(name, schema, sent_by, returned_by)}
                      class #{RubyNames.constant(name)} < VaultModel
              #{fields(name, schema, required)}        end
                    end
            RUBY
          end

          def object?(schema) = OpenApiSpec.string(schema, "type") == "object"

          def summary(name, schema, sent_by, returned_by)
            description = OpenApiSpec.string(schema, "description")
            return RubyNames.comment(description) unless description.nil? || description.empty?
            return "The request body of #{methods(sent_by)}." unless sent_by.empty?
            return "The data #{methods(returned_by)} return#{'s' if returned_by.size == 1}." unless returned_by.empty?

            "The #{RubyNames.comment(name)} schema."
          end

          def methods(operations)
            operations.map { |o| "#{VaultClientGenerator.api_class(o.tag)}##{RubyNames.snake(o.id)}" }.join(", ")
          end

          def fields(name, schema, required)
            used = []
            schema.fetch("properties", {}).map do |json_name, property|
              attribute = unique(attribute_name(json_name), used)
              arguments = [":#{attribute}", type_of("#{name}.#{json_name}", property)]
              arguments << RubyNames.literal(json_name) unless attribute == json_name
              arguments << "required: true" if required.include?(json_name)
              "#{docs(property)}          field #{arguments.join(', ')}\n"
            end.join("\n")
          end

          def attribute_name(json_name)
            name = RubyNames.snake(json_name)
            RESERVED_ATTRIBUTES.include?(name) ? "#{name}_value" : name
          end

          def unique(name, used)
            result = name
            index = 2
            while used.include?(result)
              result = "#{name}_#{index}"
              index += 1
            end
            used << result
            result
          end

          def docs(property)
            lines = [RubyNames.comment(OpenApiSpec.string(property, "description") || "Not described by Vault's spec.")]
            remarks = []
            duration = OpenApiSpec.string(property, "format") == "duration"
            remarks << "A duration: seconds, or a Go duration such as \"24h\"." if duration
            if property["enum"].is_a?(Array)
              remarks << "One of: #{property['enum'].map { |value| JSON.generate(value) }.join(', ')}."
            end
            remarks << "Vault's default: #{JSON.generate(property['default'])}." if property.key?("default")
            lines << remarks.join(" ") unless remarks.empty?
            lines << "Deprecated by Vault." if OpenApiSpec.bool(property, "deprecated")
            lines.map { |line| "          # #{line}\n" }.join
          end

          # The VaultModel type a property's schema maps to: vault-client-go's type mapping, with free-form
          # values (Go's interface{}) as :any.
          def type_of(where, schema)
            reference = OpenApiSpec.ref_name(schema)
            return "-> { #{RubyNames.constant(reference)} }" if reference

            case OpenApiSpec.string(schema, "type")
            when "string" then OpenApiSpec.string(schema, "format") == "date-time" ? ":time" : ":string"
            when "integer" then ":integer"
            when "number" then ":number"
            when "boolean" then ":boolean"
            when "array" then schema.key?("items") ? "[#{type_of(where, schema['items'])}]" : "[:any]"
            when "object" then object_type(where, schema)
            when nil then ":any"
            else raise Error, "#{where} has type '#{schema['type']}', which the generator doesn't handle."
            end
          end

          def object_type(where, schema)
            if schema.key?("properties")
              raise Error,
                    "#{where} is an object with properties of its own; only free-form objects are handled inline."
            end

            values = schema["additionalProperties"]
            "{ value: #{values.is_a?(Hash) ? type_of(where, values) : ':any'} }"
          end
        end
      end
    end
  end
end
