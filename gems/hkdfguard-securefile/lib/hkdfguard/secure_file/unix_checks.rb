# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # Decides whether a file's path on Linux or macOS can be trusted: resolves it the way the kernel
    # would, from "/", checking everything it passes through. Every directory and the file itself must
    # be owned by root or a KeyFileTrust#unix_user_ids user, must not be writable by others, and may be
    # writable by its group only if that is a KeyFileTrust#unix_group_ids group. An extended ACL
    # counts too (macOS's, and Linux's POSIX ACL): an entry that lets anyone else change a file or
    # directory refuses it, as the same grant in the mode bits would. Each must also be on a filesystem
    # whose owners and modes mean what they say here: not a network filesystem or a folder shared by a
    # virtual machine's host, not a macOS volume mounted with ownership ignored, and not a FUSE
    # filesystem or macOS volume that anyone but root or a trusted user mounted. A symbolic link is followed
    # only if a trusted user owns it, and its target is then checked in turn - so macOS's root-owned
    # /etc -> private/etc works, and a link anyone else made doesn't. Nothing under /tmp, /var/tmp or
    # another world-writable directory passes, sticky or not.
    #
    # The path is checked before it is opened, not through the opened descriptor. That is enough:
    # nobody untrusted can write to any directory on the resolved path, or to the file, so nobody
    # untrusted can change what it resolves to between the check and the open.
    module UnixChecks
      # The kernel's own limit on symbolic links followed in one lookup.
      MAX_SYMBOLIC_LINKS = 40

      module_function

      # Resolves path (absolute), checking each component, and returns the resolved path, which holds
      # no symbolic link. status: a path's Native::Interop::FileStatus (lstat's view), or nil when
      # nothing is there. read_link: a symbolic link's stored target, or nil.
      # Raises FileNotFoundError when nothing is at the path or a directory on it is missing, and
      # UnauthorizedAccessError when a component isn't trusted or the path isn't a regular file.
      def resolve_trusted(path, trust, status, read_link)
        raise ArgumentError, "'#{path}' is not an absolute path." unless path.start_with?("/")

        root = status.call("/") or raise UnauthorizedAccessError, "'/' could not be examined."
        require_trusted("/", root, trust, path)

        pending = path.split("/", -1).reverse
        resolved = "/"
        resolved_type = :directory
        links = 0
        until pending.empty?
          name = pending.pop
          next if name.empty? || name == "."

          unless resolved_type == :directory
            raise FileNotFoundError.new("'#{path}' runs through '#{resolved}', which is not a directory.", path: path)
          end

          if name == ".."
            # resolved never holds a symbolic link, so its parent is its lexical parent.
            resolved = parent_of(resolved)
            next
          end

          candidate = resolved == "/" ? "/#{name}" : "#{resolved}/#{name}"
          found = status.call(candidate)
          if found.nil?
            raise FileNotFoundError.new("'#{path}' was not found ('#{candidate}' does not exist).", path: path)
          end

          if found.type == :symbolic_link
            links += 1
            target = follow(path, candidate, found, trust, links, read_link)
            resolved = "/" if target.start_with?("/")
            pending.concat(target.split("/", -1).reverse)
            next
          end

          require_trusted(candidate, found, trust, path)
          resolved = candidate
          resolved_type = found.type
        end
        return resolved if resolved_type == :regular_file

        raise untrusted(path, "it resolves to '#{resolved}', which is not a regular file")
      end

      def parent_of(path)
        slash = path.rindex("/")
        slash.nil? || slash.zero? ? "/" : path[0, slash]
      end

      def follow(path, candidate, status, trust, links, read_link)
        unless trusted_user?(status.owner_id, trust)
          raise untrusted(path, "'#{candidate}' is a symbolic link owned by uid #{status.owner_id}, and only links " \
                                "owned by root or a trusted user are followed")
        end
        raise untrusted(path, "it follows more than #{MAX_SYMBOLIC_LINKS} symbolic links") if links > MAX_SYMBOLIC_LINKS

        read_link.call(candidate) or raise untrusted(path, "'#{candidate}' could not be read as a symbolic link")
      end
      private_class_method :follow

      def require_trusted(candidate, status, trust, path)
        # First: on these, the owner and mode checked below aren't what decides who can write.
        unreliable = why_unreliable(status.filesystem, trust)
        raise untrusted(path, "'#{candidate}' is on #{unreliable}") if unreliable

        unless trusted_user?(status.owner_id, trust)
          raise untrusted(path, "'#{candidate}' is owned by uid #{status.owner_id}, not root or a trusted user")
        end
        raise untrusted(path, "'#{candidate}' is writable by every user") if status.other_write?
        if status.group_write? && !trust.unix_group_ids.include?(status.group_id)
          raise untrusted(path, "'#{candidate}' is writable by group #{status.group_id}, which is not a trusted group")
        end

        (status.acl_write_grants || []).each do |grant|
          next if trusted_grant?(grant, trust)

          raise untrusted(path, "'#{candidate}' has an access control list entry that lets #{grant} change it " \
                                "(remove it with chmod -a on macOS, setfacl -x on Linux)")
        end
      end
      private_class_method :require_trusted

      # Why filesystem's owners and modes can't be relied on; nil when they can.
      def why_unreliable(filesystem, trust)
        case filesystem&.kind
        when :network
          "a network or host-shared filesystem (#{filesystem.name}), where another machine decides who may write a " \
          "file, whatever owner and mode it shows here"
        when :owners_ignored
          "a volume (#{filesystem.name}) mounted with ownership ignored, where whoever asks is treated as each " \
          "file's owner"
        when :user_mounted
          user = filesystem.mounted_by
          return if user && trusted_user?(user, trust)

          "a filesystem (#{filesystem.name}) mounted by #{user ? "uid #{user}" : 'an unknown account'}, not root or " \
            "a trusted user, and whoever mounts one decides the owners and modes it shows"
        end
      end
      private_class_method :why_unreliable

      def trusted_grant?(grant, trust)
        return trust.unix_group_ids.include?(grant.id) if grant.group

        grant != Native::Interop::AclWriteGrant::UNKNOWN && trusted_user?(grant.id, trust)
      end
      private_class_method :trusted_grant?

      def trusted_user?(uid, trust) = uid.zero? || trust.unix_user_ids.include?(uid)
      private_class_method :trusted_user?

      def untrusted(path, why)
        UnauthorizedAccessError.new("'#{path}' is not trusted: #{why}. Keep it where only root (or a trusted " \
                                    "deployer, see KeyFileTrust) can write, all the way up from /.")
      end
      private_class_method :untrusted
    end
  end
end
