# frozen_string_literal: true

require "etc"

module HkdfGuard
  module Native
    module Interop
      module MacOs
        # The macOS calls the loader makes. File status and identity come from Ruby's own lstat; ACLs,
        # code signatures and dladdr from the system libraries, opened by absolute path (after the
        # loader has refused a DYLD_LIBRARY_PATH that could stand in for them).
        # Thin bindings: the policy they feed is MacOs::Loader's, tested on every platform with a fake.
        # These run only on macOS, in the native integration tests, so no platform's coverage counts them.
        # :nocov:
        class System
          LIB_SYSTEM = "/usr/lib/libSystem.B.dylib"
          CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
          SECURITY = "/System/Library/Frameworks/Security.framework/Security"
          RTLD_NOW = 0x2
          RTLD_LOCAL = 0x4

          K_CF_STRING_ENCODING_UTF8 = 0x0800_0100
          K_SEC_CS_CHECK_ALL_ARCHITECTURES = 1 << 0
          K_SEC_CS_STRICT_VALIDATE = 1 << 4
          K_SEC_CS_ENFORCE_REVOCATION_CHECKS = 1 << 30

          ACL_TYPE_EXTENDED = 0x100
          ACL_FIRST_ENTRY = 0
          ACL_NEXT_ENTRY = -1
          ACL_EXTENDED_ALLOW = 1
          ACL_ENTRY_ONLY_INHERIT = 1 << 8
          ID_TYPE_UID = 0
          ID_TYPE_GID = 1
          # ACL_WRITE_DATA/ADD_FILE, APPEND_DATA/ADD_SUBDIRECTORY, DELETE, DELETE_CHILD,
          # WRITE_ATTRIBUTES, WRITE_EXTATTRIBUTES, WRITE_SECURITY, CHANGE_OWNER.
          WRITE_RIGHTS = [1 << 2, 1 << 4, 1 << 5, 1 << 6, 1 << 8, 1 << 10, 1 << 12, 1 << 13].freeze

          I = Fiddle::TYPE_INT
          P = Fiddle::TYPE_VOIDP
          L = Fiddle::TYPE_LONG
          C = Fiddle::TYPE_CHAR
          U = -Fiddle::TYPE_INT

          def architecture = RbConfig::CONFIG["host_cpu"]
          def darwin_major = Etc.uname[:release].to_i
          def env(name) = ENV.fetch(name, nil)

          CTL_KERN = 1
          KERN_PROCARGS2 = 49

          # The environment this process was started with, as dyld read it: its NAME=value entries,
          # each terminated by NUL, or nil when it can't be read. sysctl KERN_PROCARGS2 gives the
          # process's start-up block - argc, the executable path, NUL padding, the argc arguments, then
          # the environment up to an empty entry - from the strings exec left in its memory. ENV's
          # changes don't reach them; Process.setproctitle and $0 = may overwrite them.
          def self.read_initial_environment
            sysctl = Fiddle::Function.new(Fiddle::Handle.new(LIB_SYSTEM)["sysctl"],
                                          [P, U, P, P, P, Fiddle::TYPE_SIZE_T], I)
            name = [CTL_KERN, KERN_PROCARGS2, Process.pid].pack("i3")
            size = [0].pack("J")
            return nil unless sysctl.call(name, 3, nil, size, nil, 0).zero?

            block = "\0".b * size.unpack1("J")
            return nil unless sysctl.call(name, 3, block, size, nil, 0).zero?

            environment_of(block.byteslice(0, size.unpack1("J")))
          rescue Fiddle::DLError
            nil
          end

          # The environment entries of a KERN_PROCARGS2 block. Ruby's Process.setproctitle and $0 =
          # zero the whole area the arguments and environment strings sit in, however short the new
          # title, leaving the first argument and nothing after it. An argument after the first read as
          # empty is that overwrite; so, as it can't be told apart, is a lone argument with no
          # environment. Either gives "\0" - an empty entry, which the loader refuses as overwritten.
          def self.environment_of(block)
            return nil if block.bytesize < 4

            argc = block.unpack1("l")
            strings = block.byteslice(4..).split("\0", 2).last.to_s.sub(/\A\0+/, "").split("\0", -1)
            return nil if argc.negative? || strings.size <= argc

            entries = strings.drop(argc).take_while { !_1.empty? }
            return "\0".b if strings.take(argc).drop(1).any?(&:empty?) || (argc < 2 && entries.empty?)

            entries.map { "#{_1}\0" }.join.b
          end
          STARTUP_ENVIRONMENT = RUBY_PLATFORM.include?("darwin") ? read_initial_environment&.freeze : nil

          # The block read when this file was required; if that failed, read now. nil when it can't be.
          def initial_environment = STARTUP_ENVIRONMENT || self.class.read_initial_environment
          def euid = Process.euid

          # The account's home folder from the user database - not $HOME, which the caller controls.
          def home_directory
            Etc.getpwuid(Process.euid)&.dir
          rescue ArgumentError
            nil
          end

          # 0 when path exists, else lstat's errno.
          def probe(path)
            File.lstat(path)
            0
          rescue SystemCallError => e
            e.errno
          end

          def status(path)
            stat = File.lstat(path)
            grants = stat.symlink? ? nil : acl_write_grants(path)
            FileStatus.from_stat(stat, grants)
          end

          def identity(path) = FileIdentity.from_stat(File.lstat(path))

          def read_head(path, limit) = File.binread(path, limit) || "".b

          def open_library(path) = Fiddle::Handle.new(path, RTLD_NOW | RTLD_LOCAL)

          def close_library(handle) = handle.close

          # The path of the image export is in, as dyld reports it, or nil.
          def image_path(handle, export)
            address = handle.sym(export)
            info = Fiddle::Pointer.malloc(4 * Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE)
            return nil if function(LIB_SYSTEM, "dladdr", [P, P], I).call(address, info).zero?

            name = Fiddle::Pointer.new(info[0, Fiddle::SIZEOF_VOIDP].unpack1("J"))
            name.null? ? nil : name.to_s.force_encoding(Encoding::UTF_8)
          rescue Fiddle::DLError
            nil
          end

          def check_code_signature(path, requirement)
            code_signature_status(path, requirement, K_SEC_CS_CHECK_ALL_ARCHITECTURES | K_SEC_CS_STRICT_VALIDATE)
          end

          def check_code_signature_revocation(path, requirement)
            code_signature_status(path, requirement, K_SEC_CS_CHECK_ALL_ARCHITECTURES | K_SEC_CS_STRICT_VALIDATE |
                                                     K_SEC_CS_ENFORCE_REVOCATION_CHECKS)
          end

          # The principals path's extended ACL lets write it: allow entries that apply to it (not
          # inherit-only) granting any write right.
          def acl_write_grants(path)
            acl = function(LIB_SYSTEM, "acl_get_link_np", [P, I], P).call(path, ACL_TYPE_EXTENDED)
            if acl.null?
              errno = Fiddle.last_error
              return [] if errno == Errno::ENOENT::Errno

              raise IOError, "Could not read the access control list of '#{path}' (errno #{errno})."
            end
            begin
              entries(acl, path).filter_map { |entry| write_grant(entry, path) }
            ensure
              function(LIB_SYSTEM, "acl_free", [P], I).call(acl)
            end
          end

          private

          def entries(acl, _path)
            entry = pointer_slot
            id = ACL_FIRST_ENTRY
            found = []
            while function(LIB_SYSTEM, "acl_get_entry", [P, I, P], I).call(acl, id, entry).zero?
              found << Fiddle::Pointer.new(entry[0, Fiddle::SIZEOF_VOIDP].unpack1("J"))
              id = ACL_NEXT_ENTRY
            end
            found
          end

          def write_grant(entry, path)
            tag = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
            flags = pointer_slot
            permissions = pointer_slot
            if function(LIB_SYSTEM, "acl_get_tag_type", [P, P], I).call(entry, tag).nonzero? ||
               function(LIB_SYSTEM, "acl_get_flagset_np", [P, P], I).call(entry, flags).nonzero? ||
               function(LIB_SYSTEM, "acl_get_permset", [P, P], I).call(entry, permissions).nonzero?
              raise IOError, "Could not read an entry of the access control list of '#{path}'."
            end
            return nil unless tag[0, 4].unpack1("l") == ACL_EXTENDED_ALLOW
            return nil if function(LIB_SYSTEM, "acl_get_flag_np", [P, I], I).call(slot_value(flags),
                                                                                  ACL_ENTRY_ONLY_INHERIT) == 1

            perms = slot_value(permissions)
            granted = WRITE_RIGHTS.any? do |right|
              function(LIB_SYSTEM, "acl_get_perm_np", [P, I], I).call(perms, right) == 1
            end
            granted ? grantee(entry) : nil
          end

          def grantee(entry)
            guid = function(LIB_SYSTEM, "acl_get_qualifier", [P], P).call(entry)
            return AclWriteGrant::UNKNOWN if guid.null?

            begin
              id = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
              type = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
              return AclWriteGrant::UNKNOWN if function(LIB_SYSTEM, "mbr_uuid_to_id", [P, P, P], I).call(guid, id,
                                                                                                         type).nonzero?

              case type[0, 4].unpack1("l")
              when ID_TYPE_UID then AclWriteGrant.new(group: false, id: id[0, 4].unpack1("L"))
              when ID_TYPE_GID then AclWriteGrant.new(group: true, id: id[0, 4].unpack1("L"))
              else AclWriteGrant::UNKNOWN
              end
            ensure
              function(LIB_SYSTEM, "acl_free", [P], I).call(guid)
            end
          end

          def code_signature_status(path, requirement_text, flags)
            references = []
            bytes = path.b
            url = function(CORE_FOUNDATION, "CFURLCreateFromFileSystemRepresentation", [P, P, L, C], P)
                  .call(nil, bytes, bytes.bytesize, 0)
            return -1 if url.null?

            references << url
            code = pointer_slot
            status = function(SECURITY, "SecStaticCodeCreateWithPath", [P, U, P], I).call(url, 0, code)
            return status unless status.zero?

            references << slot_value(code)
            text = function(CORE_FOUNDATION, "CFStringCreateWithCString", [P, P, U], P)
                   .call(nil, requirement_text, K_CF_STRING_ENCODING_UTF8)
            return -1 if text.null?

            references << text
            requirement = pointer_slot
            status = function(SECURITY, "SecRequirementCreateWithString", [P, U, P], I).call(text, 0, requirement)
            return status unless status.zero?

            references << slot_value(requirement)
            function(SECURITY, "SecStaticCodeCheckValidity", [P, U, P], I).call(slot_value(code), flags,
                                                                                slot_value(requirement))
          ensure
            references.reverse_each { |reference| function(CORE_FOUNDATION, "CFRelease", [P], Fiddle::TYPE_VOID).call(reference) }
          end

          def pointer_slot
            Fiddle::Pointer.malloc(Fiddle::SIZEOF_VOIDP, Fiddle::RUBY_FREE).tap do |slot|
              slot[0, Fiddle::SIZEOF_VOIDP] = "\0" * Fiddle::SIZEOF_VOIDP
            end
          end

          def slot_value(slot) = Fiddle::Pointer.new(slot[0, Fiddle::SIZEOF_VOIDP].unpack1("J"))

          def function(library, name, arguments, result)
            @functions ||= {}
            @functions[[library, name]] ||= Fiddle::Function.new(handle(library)[name], arguments, result, name: name)
          end

          def handle(library)
            @handles ||= {}
            @handles[library] ||= Fiddle::Handle.new(library, RTLD_NOW | RTLD_LOCAL)
          end
        end
        # :nocov:
      end
    end
  end
end
