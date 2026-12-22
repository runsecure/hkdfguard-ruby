# frozen_string_literal: true

require "json"

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Generates the client's typed API from Vault's OpenAPI document (.NET
      # HkdfGuard.Integration.HashiCorpVault.Generator). Not part of the gem: run it with rake vault:generate.
      module Generator
        # The spec or the settings use something the generator doesn't handle.
        class Error < StandardError; end

        # One endpoint and method.
        Operation = Data.define(:id, :tag, :verb, :path, :summary, :description, :path_description, :deprecated,
                                :unauthenticated, :sudo, :parameters, :request_schema, :response_schema)

        # A path or query parameter; schema is nil if it has none.
        Parameter = Data.define(:name, :location, :description, :schema) do
          # Whether this is the path parameter where the auth method or secrets engine is mounted.
          def mount_path? = location == "path" && name.end_with?("_mount_path")
        end

        # What the generator needs from Vault's OpenAPI document (parsed JSON), in document order.
        class OpenApiSpec
          METHODS = %w[get put post delete patch].freeze
          PREFIX = "#/components/schemas/"

          attr_reader :api_version, :operations, :schemas

          # Raises Error for an operation without an id or one tag, or something the generator doesn't handle.
          def initialize(root)
            @api_version = root.fetch("info").fetch("version").to_s
            @operations = root.fetch("paths").flat_map { |path, item| path_operations(path, item) }
            @schemas = root.fetch("components").fetch("schemas")
          end

          def self.string(element, name)
            value = element.is_a?(Hash) ? element[name] : nil
            value.is_a?(String) ? value : nil
          end

          def self.bool(element, name) = element.is_a?(Hash) && element[name] == true

          # The schema a $ref names, without its "#/components/schemas/" prefix; nil if schema isn't a $ref.
          def self.ref_name(schema)
            reference = string(schema, "$ref")
            return nil if reference.nil?
            return reference.delete_prefix(PREFIX) if reference.start_with?(PREFIX)

            raise Error, "Unsupported $ref '#{reference}': only #{PREFIX}... is handled."
          end

          private

          def path_operations(path, item)
            shared = parameters(item)
            item.filter_map do |method, operation|
              next unless METHODS.include?(method)

              id = self.class.string(operation, "operationId")
              raise Error, "#{method} #{path} has no operationId." if id.nil?

              operation(id, method, path, item, operation, shared)
            end
          end

          def operation(id, method, path, item, operation, shared)
            tags = operation.fetch("tags", [])
            unless tags.size == 1
              raise Error,
                    "Operation #{id} has #{tags.size} tags; the generator expects exactly one."
            end

            # The operation's parameters first, then the path's it doesn't override, as openapi-generator orders them.
            own = parameters(operation)
            inherited = shared.reject { |s| own.any? { |o| o.name == s.name && o.location == s.location } }
            Operation.new(
              id: id, tag: tags.first, verb: method.upcase, path: path,
              summary: self.class.string(operation, "summary"),
              description: self.class.string(operation, "description"),
              path_description: self.class.string(item, "description"),
              deprecated: self.class.bool(operation, "deprecated"),
              unauthenticated: either?(operation, item, "x-vault-unauthenticated"),
              sudo: either?(operation, item, "x-vault-sudo"),
              parameters: own + inherited, request_schema: request_schema(id, operation),
              response_schema: response_schema(operation)
            )
          end

          def either?(operation, item, name) = self.class.bool(operation, name) || self.class.bool(item, name)

          def parameters(element)
            element.fetch("parameters", []).map do |parameter|
              Parameter.new(name: parameter["name"], location: parameter["in"],
                            description: self.class.string(parameter, "description"), schema: parameter["schema"])
            end
          end

          def request_schema(id, operation)
            body = operation["requestBody"]
            return nil if body.nil?

            content = body.fetch("content")
            unless content.key?("application/json") && content.size == 1
              raise Error, "Operation #{id} has a request body that isn't only application/json."
            end

            content["application/json"].fetch("schema")
          end

          # The first 2xx response's JSON schema, if it has one.
          def response_schema(operation)
            first = operation.fetch("responses", {}).find { |status, _| status.start_with?("2") }
            first&.last&.dig("content", "application/json", "schema")
          end
        end
      end
    end
  end
end
