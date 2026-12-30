# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      module Generator
        # Writes one API class: a method per operation, sending through VaultClient#perform.
        module ApiWriter
          # Names the generated methods use themselves, so a parameter can't take them.
          RESERVED_PARAMETERS = %w[options request request_path query].freeze
          PLACEHOLDER = /([^{]*)\{([^}]*)\}/

          module_function

          def file(spec, tag, operations)
            type = VaultClientGenerator.api_class(tag)
            methods = operations.map { |operation| method(operation) }
            summary = RubyNames.comment(VaultClientGenerator.tag_summary(tag))
            head = <<~RUBY.gsub(/^(?=.)/, "      ")
              # #{summary} Reached through VaultClient##{RubyNames.snake(tag)}.
              class #{type}
                def initialize(client)
                  @client = client
                end
            RUBY
            VaultClientGenerator.source(spec, "#{head}#{methods.map { |code| "\n#{code}" }.join}      end\n")
          end

          def method(operation)
            parameters = Parameters.new(operation)
            request_type = request_type(operation)
            response_type = response_type(operation)
            arguments = parameters.path.map { |p| parameters.names[p] }
            arguments << "request" if request_type
            arguments.concat(parameters.query.map { |p| parameters.names[p] })
            arguments << "options = nil"

            signature = "def #{RubyNames.snake(operation.id)}(#{arguments.join(', ')})"
            "#{docs(operation, parameters, request_type, response_type)}        #{signature}\n" \
              "#{body(operation, parameters, request_type, response_type)}        end\n"
          end

          def response_type(operation)
            name = OpenApiSpec.ref_name(operation.response_schema)
            name && "Schema::#{RubyNames.constant(name)}"
          end

          def request_type(operation)
            schema = operation.request_schema
            return nil if schema.nil?

            name = OpenApiSpec.ref_name(schema)
            return "Schema::#{RubyNames.constant(name)}" if name
            return "Hash" if free_form?(schema)

            raise Error, "Operation #{operation.id}'s request body is neither a $ref nor a free-form object."
          end

          def free_form?(schema) = OpenApiSpec.string(schema, "type") == "object" && !schema.key?("properties")

          def docs(operation, parameters, request_type, response_type)
            lines = [summary(operation), "", remarks(operation, parameters), ""]
            parameters.all.each { |p| lines << "#{parameters.names[p]}: #{parameter_doc(p)}" }
            if request_type
              lines << "request: The request body#{request_type == 'Hash' ? ', a Hash' : ", a #{request_type}"}."
            end
            lines << options_doc(operation, parameters)
            data = response_type ? "a #{response_type}" : "the JSON as it is"
            lines << "Returns a VaultResponse whose data is #{data}, or nil if Vault's answer has no body; " \
                     "raises VaultResponseError if Vault refuses the request."
            lines << "Deprecated by Vault." if operation.deprecated
            lines.map { |line| line.empty? ? "        #\n" : "        # #{line}\n" }.join
          end

          def summary(operation)
            text = operation.summary || operation.description || operation.path_description
            RubyNames.comment(text || "#{operation.verb} /v1#{operation.path}.")
          end

          def remarks(operation, parameters)
            text = "#{operation.verb} /v1#{RubyNames.comment(operation.path)}"
            text << " with list=true" if parameters.lists
            text << "."
            text << " #{RubyNames.comment(operation.description)}" if operation.summary && operation.description
            text << " Needs no token." if operation.unauthenticated
            text << " Needs a token with sudo capability." if operation.sudo
            text
          end

          def parameter_doc(parameter)
            doc = RubyNames.comment(parameter.description || "The #{parameter.name} #{parameter.location} parameter.")
            # parameter_type has already refused a parameter without a schema.
            if parameter.schema.key?("default")
              doc += " Vault's default: #{JSON.generate(parameter.schema['default'])}."
            end
            doc
          end

          def options_doc(operation, parameters)
            return "options: Settings for this request." unless parameters.mount

            engine = operation.tag == "auth" ? "auth method" : "secrets engine"
            "options: Settings for this request; its mount_path is where the #{engine} is mounted, " \
              "#{parameters.mount_default.dump} by default."
          end

          def body(operation, parameters, request_type, response_type)
            code = parameters.all.map { |p| required(parameters.names[p]) }
            code << required("request") if request_type
            code << "" unless code.empty?
            code << "request_path = #{path_expression(operation, parameters)}"
            code << "query = VaultClient.query_parameters(options)"
            code << "query << %w[list true]" if parameters.lists
            parameters.query.each do |p|
              code << "query << [#{RubyNames.literal(p.name)}, VaultClient.format_query_value(#{parameters.names[p]})]"
            end
            arguments = [operation.verb.dump, "request_path", request_type ? "request" : "nil", "query", "options",
                         response_type || "nil"]
            code << "@client.perform(#{arguments.join(', ')})"
            code.map { |line| line.empty? ? "\n" : "          #{line}\n" }.join
          end

          def required(name) = "raise ArgumentError, \"#{name} is required.\" if #{name}.nil?"

          # "/v1" + the path, its placeholders filled in - each escaped as one segment, the mount path with
          # options' or the default - as vault-client-go's strings.Replace(..., url.PathEscape(...)). Only
          # the mount path and a parameter named "path" (a secret's) may hold a '/'; any other names one
          # thing, and a '/' in it would reach another endpoint, so it is refused (escape_name_segment).
          def path_expression(operation, parameters)
            parts = []
            literal = +"/v1"
            "#{operation.path}{}".scan(PLACEHOLDER) do |text, name|
              literal << text
              break if name.empty?

              parts << RubyNames.literal(literal) unless literal.empty?
              literal = +""
              parts << placeholder(operation, parameters, name)
            end
            parts << RubyNames.literal(literal) unless literal.empty?
            parts.join(" + ")
          end

          def placeholder(operation, parameters, name)
            if parameters.mount&.name == name
              # Straight under /v1/ a secrets engine's; under /v1/auth/ an auth method's, which reaches nothing else.
              method = operation.path.start_with?("/{#{name}}") ? "secrets_mount_path_or" : "mount_path_or"
              mount = "VaultClient.#{method}(options, #{RubyNames.literal(parameters.mount_default)})"
              return "VaultClient.escape_path_segment(#{mount}, \"options.mount_path\")"
            end

            parameter = parameters.path.find { |p| p.name == name }
            if parameter.nil?
              raise Error,
                    "Operation #{operation.id}'s path #{operation.path} has a placeholder {#{name}} with no parameter."
            end

            variable = parameters.names[parameter]
            if name == "path" && operation.path.start_with?("/{#{parameters.mount&.name}}/{path}")
              return "VaultClient.escape_secret_path(#{variable}, options, #{variable.dump})"
            end

            escape = name == "path" ? "escape_path_segment" : "escape_name_segment"
            "VaultClient.#{escape}(#{variable}, #{variable.dump})"
          end

          # An operation's parameters, as the generated method takes them.
          class Parameters
            attr_reader :mount, :path, :query, :lists, :names

            def initialize(operation)
              @operation = operation
              parameters = operation.parameters
              @mount = parameters.find(&:mount_path?)
              @path = parameters.select { |p| p.location == "path" && !p.mount_path? }
              @query = parameters.select { |p| p.location == "query" && p.name != "list" }
              @lists = parameters.any? { |p| p.location == "query" && p.name == "list" }
              other = parameters.find { |p| !%w[path query].include?(p.location) }
              if other
                raise Error, "Operation #{operation.id} has a #{other.location} parameter, #{other.name}; " \
                             "only path and query parameters are handled."
              end
              name_all
            end

            def all = @path + @query

            def mount_default
              value = OpenApiSpec.string(@mount.schema, "default")
              return value unless value.nil? || value.empty?

              raise Error, "Operation #{@operation.id}'s mount path parameter #{@mount.name} has no default."
            end

            private

            # Ruby names for the parameters, kept clear of each other and of the generated code's own;
            # each checked to be a type a query value or path segment can be.
            def name_all
              @names = {}.compare_by_identity
              all.each do |parameter|
                check_type(parameter)
                @names[parameter] = RubyNames.variable(parameter.name, RESERVED_PARAMETERS + @names.values)
              end
              mount_default if @mount
            end

            def check_type(parameter)
              type = OpenApiSpec.string(parameter.schema, "type")
              return if %w[string integer boolean].include?(type)

              raise Error, "Operation #{@operation.id}'s parameter #{parameter.name} is a #{type || 'typeless'}; " \
                           "only string, integer and boolean are handled."
            end
          end
        end
      end
    end
  end
end
