# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # How VaultClient's generated methods fill in a path: each a class method of VaultClient's.
      module VaultPaths
        UNRESERVED = /[^A-Za-z0-9\-._~]/n
        private_constant :UNRESERVED

        # For the generated methods: options' mount path, or the endpoint's default.
        def mount_path_or(options, default_mount_path)
          mount_path = options&.mount_path
          mount_path = mount_path&.delete_prefix("/")&.delete_suffix("/")
          mount_path.nil? || mount_path.empty? ? default_mount_path : mount_path
        end

        # For the generated methods of a secrets engine: mount_path_or's, refused if it holds sys, auth or
        # identity where VaultHttp.check_secrets_mount_path doesn't allow it.
        def secrets_mount_path_or(options, default_mount_path)
          mount_path_or(options, default_mount_path).tap do |mount_path|
            VaultHttp.check_secrets_mount_path(mount_path, options&.allow_reserved_mount_segments)
          end
        end

        # For the generated methods: escape_path_segment for a path that goes straight after a secrets
        # engine's mount path, refused if VaultHttp.check_secret_path_after_mount refuses it.
        def escape_secret_path(value, options, parameter = "value")
          VaultHttp.check_secret_path_after_mount(value.to_s, options&.allow_reserved_mount_segments)
          escape_path_segment(value, parameter)
        end

        # For the generated methods: a mount path or a secret's path, which may be several segments -
        # sent as one, its '/' escaped, which Vault decodes. A "." or ".." segment anywhere is refused, and
        # an empty one ("/", "a//b", "/a"), as the generic methods refuse them.
        def escape_path_segment(value, parameter = "value")
          raise ArgumentError, "A path parameter can't be empty (#{parameter})." if value.to_s.empty?

          segments = value.to_s.split("/", -1)
          raise ArgumentError, "A path parameter can't have an empty segment (#{parameter})." if segments.any?(&:empty?)
          if segments.intersect?([".", ".."])
            raise ArgumentError, "A path parameter can't hold a '.' or '..' segment: it would be resolved as a " \
                                 "relative path (#{parameter})."
          end

          escape_data(value.to_s)
        end

        # For the generated methods: a parameter that names one thing - a key, a role, a user - so is one
        # segment. A '/' is refused (Vault decodes an escaped one, so "victim/rotate" would reach another
        # endpoint with the client's token), and '\' with it, which some proxies read as '/'.
        def escape_name_segment(value, parameter = "value")
          value = value.to_s
          raise ArgumentError, "A path parameter can't be empty (#{parameter})." if value.empty?
          if value.match?(%r{[/\\]})
            raise ArgumentError,
                  "This parameter (#{parameter}) names one path segment, so can't hold '/' or '\\': Vault would " \
                  "read what follows as more of the path, and the request would reach another endpoint. " \
                  "Validate names that come from outside the application; for a path Vault itself allows " \
                  "a '/' in, use the generic read, write, list and delete methods."
          end
          if [".", ".."].include?(value)
            raise ArgumentError,
                  "'#{value}' can't be a path parameter (#{parameter}): it would be resolved as a relative " \
                  "path segment."
          end

          escape_data(value)
        end

        # Uri.EscapeDataString: everything but unreserved characters, as UTF-8 %XX.
        def escape_data(value) = value.b.gsub(UNRESERVED) { |byte| format("%%%02X", byte.ord) }
      end
    end
  end
end
