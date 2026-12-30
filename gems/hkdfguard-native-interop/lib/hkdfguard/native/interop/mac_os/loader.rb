# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # macOS: the library is loaded from exactly one place - system-wide, or for this user - and only
      # after its location, code signature, version and environment check out.
      module MacOs
        # Verifies and opens libhkdfguard.dylib. In order:
        # 1. Apple silicon, macOS 13 or later.
        # 2. No DYLD_* variable that injects or substitutes code - DYLD_LIBRARY_PATH among them,
        #    whatever it holds - in the environment the process started with (which dyld read; from
        #    sysctl KERN_PROCARGS2, read when this gem is required) or the current one.
        # 3. The path: the system-wide install if present, else - only when the application opted in
        #    (Interop.allow_mac_user_install) - this account's. Nothing is searched. The per-user
        #    install can't be defended against another process of the same user, which may write to its
        #    folder: such a process could put an older signed release there, or swap the library between
        #    these checks and dlopen. It is for developer machines.
        # 4. The file, and every folder above it, owned by root (or, for the per-user install, this
        #    user), writable by no one else - by permission bits or ACL entry - and no symbolic link.
        #    The exception: wheel or admin may write to the root-owned SHARED_SYSTEM_DIRECTORIES if
        #    they are sticky. Without the sticky bit a member of admin could, with no password, rename
        #    the install's folder aside between these checks and dlopen.
        # 5. Signed by the HkdfGuard team's Developer ID (CODE_REQUIREMENT), its certificate unrevoked.
        # 6. A thin arm64 image, version 0.9.4 or later.
        # 7. Unchanged since step 3 (device, inode, size, times; its folder and the one above too).
        # 8. Opened; dyld must report the image it mapped is that path, which must still be unchanged
        #    and still validly signed - else it is closed again.
        class Loader
          FILE_NAME = "libhkdfguard.dylib"
          SYSTEM_DIRECTORY = "/Library/Application Support/HkdfGuard/v1"
          USER_DIRECTORY_UNDER_HOME = ".hkdfguard/v1"
          SYSTEM_PATH = "#{SYSTEM_DIRECTORY}/#{FILE_NAME}".freeze
          TEAM_ID = "MFW3T8R8J3"
          CODE_REQUIREMENT =
            'identifier "libhkdfguard" and anchor apple generic ' \
            "and certificate 1[field.1.2.840.113635.100.6.2.6] exists " \
            "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists " \
            "and certificate leaf[subject.OU] = \"#{TEAM_ID}\"".freeze
          ADMINISTRATIVE_GROUPS = [0, 80].freeze
          SHARED_SYSTEM_DIRECTORIES = ["/", "/Library", "/Library/Application Support", "/Users"].freeze
          MINIMUM_LIBRARY_VERSION = 0x0000_0904
          VERSION_READ_LIMIT = 64 * 1024
          # Darwin 22 is macOS 13.
          MINIMUM_DARWIN_MAJOR = 22
          PROBE_EXPORT = "hkdfguard_wrap_dek"
          # Refused whatever they hold. A DYLD_LIBRARY_PATH directory was once checked for files named
          # like the library and its dependencies, but a file planted there after that check, while the
          # signature is verified, would still be what dyld loads.
          REFUSED_DYLD_VARIABLES = %w[DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH
                                      DYLD_VERSIONED_LIBRARY_PATH DYLD_VERSIONED_FRAMEWORK_PATH
                                      DYLD_IMAGE_SUFFIX DYLD_FALLBACK_LIBRARY_PATH
                                      DYLD_FALLBACK_FRAMEWORK_PATH].freeze
          ENOENT = 2
          ENOTDIR = 20

          MACH_MAGIC_64 = 0xFEEDFACF
          FAT_MAGICS = [0xCAFEBABE, 0xCAFEBABF].freeze
          CPU_TYPE_ARM64 = 0x0100000C
          LC_ID_DYLIB = 0xD
          # LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB.
          LOAD_COMMANDS_NAMING_A_DYLIB = [0xC, 0x8000_0018, 0x8000_001F, 0x20, 0x8000_0023].freeze
          MACH_HEADER_64_SIZE = 32
          DYLIB_COMMAND_SIZE = 24

          def self.user_path(home) = "#{home.sub(%r{/+\z}, '')}/#{USER_DIRECTORY_UNDER_HOME}/#{FILE_NAME}"

          # system: the OS calls (MacOs::System, or a fake). allow_user_install: whether this account's
          # install may be used when there is no system-wide one.
          def initialize(system, allow_user_install: false)
            @system = system
            @allow_user_install = allow_user_install
          end

          # Verifies and opens the library: a LoadedLibrary.
          def load
            require_supported_platform(@system.architecture, @system.darwin_major)
            refuse_shadowing(@system.method(:env), startup_environment(@system.initial_environment))
            path, system_wide = choose_path(@system.method(:probe), @system.home_directory)
            verified = snapshot(path)
            verify_location(path, @system.method(:status), system_wide ? [0] : [0, @system.euid])
            verify_signature(path, @system.check_code_signature(path, CODE_REQUIREMENT))
            RevocationPolicy.verify(path, @system.check_code_signature_revocation(path, CODE_REQUIREMENT))
            head = @system.read_head(path, VERSION_READ_LIMIT)
            verify_version(path, head)
            verify_unchanged(verified, snapshot(path), loaded: false)
            handle = @system.open_library(path)
            begin
              verify_loaded_image(path, @system.image_path(handle, PROBE_EXPORT))
              verify_unchanged(verified, snapshot(path), loaded: true)
              verify_signature(path, @system.check_code_signature(path, CODE_REQUIREMENT))
            rescue StandardError
              @system.close_library(handle)
              raise
            end
            LoadedLibrary.new(handle: handle, path: path,
                              version: self.class.format_version(self.class.library_version(head)))
          end

          def require_supported_platform(architecture, darwin_major)
            unless %w[arm64 aarch64].include?(architecture)
              rosetta = if architecture == "x86_64"
                          " - an Intel Mac, or an x86_64 Ruby running under Rosetta; on " \
                            "Apple silicon, use an arm64 Ruby."
                        else
                          "."
                        end
              raise PlatformNotSupportedError,
                    "The HkdfGuard native KMS library requires Apple silicon: an arm64 process on an arm64 Mac. " \
                    "This process is #{architecture}#{rosetta}"
            end
            return if darwin_major >= MINIMUM_DARWIN_MAJOR

            raise PlatformNotSupportedError,
                  "The HkdfGuard native KMS library requires macOS 13 or later; this is Darwin #{darwin_major} " \
                  "(macOS #{darwin_major - 9})."
          end

          # [path, system_wide]: the system-wide install when present, else this account's, if allowed.
          def choose_path(probe, home)
            return [SYSTEM_PATH, true] if present?(SYSTEM_PATH, probe, "system-wide")

            unless home&.start_with?("/")
              raise NativeLibraryNotFoundError,
                    "The HkdfGuard native KMS library is not installed. Install it at '#{SYSTEM_PATH}' " \
                    "(system-wide); " \
                    "it is never loaded from anywhere else."
            end
            user = self.class.user_path(home)
            if present?(user, probe, "per-user")
              return [user, false] if @allow_user_install

              raise SecurityCheckError,
                    "The HkdfGuard native library is installed only for this user, at '#{user}', which is loaded " \
                    "only when the application opts in with HkdfGuard::Native::Interop.allow_mac_user_install " \
                    "before it first uses the library: another process of this user could replace that library as " \
                    "it is loaded, so it is for developer machines. Install it system-wide, at '#{SYSTEM_PATH}', " \
                    "for production."
            end

            raise NativeLibraryNotFoundError,
                  "The HkdfGuard native KMS library is not installed. Install it at '#{SYSTEM_PATH}' " \
                  "(system-wide), or - on a developer machine, with " \
                  "HkdfGuard::Native::Interop.allow_mac_user_install - at '#{user}' (this user); it is never loaded " \
                  "from anywhere else."
          end

          # env: the current environment's lookup; initial: the startup environment, name to value.
          def refuse_shadowing(env, initial)
            REFUSED_DYLD_VARIABLES.each do |name|
              unless initial[name].to_s.empty?
                raise SecurityCheckError,
                      "#{name} was set when this process started, so dyld may have injected code into it or " \
                      "substituted a library the HkdfGuard native library uses; refusing to load it. Start the " \
                      "process without #{name}."
              end
              next if env.call(name).to_s.empty?

              raise SecurityCheckError,
                    "#{name} is set, so dyld may inject code into this process or substitute a library the HkdfGuard " \
                    "native library uses; refusing to load it. Unset #{name}."
            end
          end

          # The environment the process started with, name to value, from its block of NAME=value
          # entries, each terminated by NUL. Anything else - no block, an empty entry, an entry with no
          # name - is what's left when the block was overwritten (Process.setproctitle, $0 =) or
          # couldn't be read, and refuses.
          def startup_environment(block)
            if block.nil?
              raise SecurityCheckError,
                    "Could not read the environment this process started with (sysctl KERN_PROCARGS2), so the " \
                    "variables dyld was given can't be checked; refusing to load the HkdfGuard native library."
            end
            return {} if block.empty?

            entries = block.b.split("\0", -1)
            return entries[0..-2].to_h { _1.split("=", 2) } if entries.last.empty? && entries[0..-2].all?(/\A[^=]+=/)

            raise SecurityCheckError,
                  "The environment this process started with (sysctl KERN_PROCARGS2) doesn't read as NAME=value " \
                  "entries; it was overwritten (by Process.setproctitle or $0 =, before the HkdfGuard gems were " \
                  "required). Refusing to load the HkdfGuard native library: require it before changing the " \
                  "process title."
          end

          def verify_version(path, head)
            if self.class.universal?(head)
              raise SecurityCheckError,
                    "'#{path}' is a universal (fat) file; the HkdfGuard native library is released as a single arm64 " \
                    "image, and which slice of a universal file dyld maps is decided by a header no signature " \
                    "covers. " \
                    "Refusing to load it."
            end
            version = self.class.library_version(head)
            if version.nil?
              raise SecurityCheckError,
                    "'#{path}' is not an arm64 Mach-O library whose version can be read; refusing to load it."
            end
            return if version >= MINIMUM_LIBRARY_VERSION

            raise SecurityCheckError,
                  "'#{path}' is HkdfGuard native library version #{self.class.format_version(version)}, older than " \
                  "the " \
                  "minimum this package accepts (#{self.class.format_version(MINIMUM_LIBRARY_VERSION)}); install a " \
                  "current release."
          end

          # The file, its folder and the folder above: what a TOCTOU swap would change.
          def self.identity_paths(path) = [path, parent_of(path), parent_of(parent_of(path))]

          def snapshot(path)
            self.class.identity_paths(path).map { |p| [p, @system.identity(p)] }
          rescue SystemCallError, IOError => e
            raise SecurityCheckError,
                  "'#{path}' or its directory could not be examined (#{e.message}); refusing to load it."
          end

          def verify_unchanged(verified, after, loaded:)
            verified.zip(after).each do |(path, before), (_, now)|
              next if before == now

              raise SecurityCheckError, loaded ? changed_after_load(path) : changed_during_verification(path)
            end
          end

          def verify_loaded_image(expected, loaded)
            if loaded.nil?
              raise SecurityCheckError,
                    "The library loaded for '#{expected}' has no '#{PROBE_EXPORT}' export, or dyld cannot say where " \
                    "it " \
                    "came from; it is not the HkdfGuard native library and has been unloaded."
            end
            return if loaded == expected

            raise SecurityCheckError,
                  "dyld loaded '#{loaded}' in place of the verified '#{expected}' after it was verified; it has been " \
                  "unloaded and the HkdfGuard native library was not loaded."
          end

          def verify_location(path, get_status, trusted_owners)
            file = get_status.call(path)
            unless file.type == :regular_file
              raise SecurityCheckError, "'#{path}' is not a regular file (it is a #{FileStatus.describe(file.type)})."
            end

            verify_component(path, file, trusted_owners)
            directory = self.class.parent_of(path)
            until directory.nil?
              status = get_status.call(directory)
              unless status.type == :directory
                raise SecurityCheckError,
                      "'#{directory}' is not a directory (it is a #{FileStatus.describe(status.type)}); the library " \
                      "is " \
                      "only loaded through a real path."
              end
              verify_component(directory, status, trusted_owners)
              directory = self.class.parent_of(directory)
            end
          end

          def verify_component(path, status, trusted_owners)
            unless status.owner_id.zero? || trusted_owners.include?(status.owner_id)
              raise SecurityCheckError,
                    "'#{path}' is owned by uid #{status.owner_id}; the HkdfGuard native library is only loaded from " \
                    "a " \
                    "location owned by #{trusted_owners.size == 1 ? 'root' : 'root or the current user'}."
            end
            if status.other_write?
              raise SecurityCheckError,
                    "'#{path}' is writable by every user; the HkdfGuard native library is only loaded from a " \
                    "location " \
                    "only its owner can modify."
            end
            if status.group_write? && !sticky_admin_directory?(path, status)
              raise SecurityCheckError,
                    "'#{path}' is writable by group #{status.group_id}; the HkdfGuard native library is only loaded " \
                    "from a " \
                    "location only its owner can modify (administrators may also write to the system " \
                    "directories above an install, but only if sticky: " \
                    "#{SHARED_SYSTEM_DIRECTORIES.sort.join(', ')}). Remove group write (chmod g-w)."
            end
            # Only a trusted owner may hold an ACL entry. A group never may, not even an administrative
            # one on a shared system directory: the entry can grant deleting what is in it, whatever
            # the sticky bit says.
            (status.acl_write_grants || []).each do |grant|
              next if !grant.group && grant != AclWriteGrant::UNKNOWN && trusted_owners.include?(grant.id)

              raise SecurityCheckError,
                    "'#{path}' has an access control list entry that lets #{grant} change it; the HkdfGuard native " \
                    "library is only loaded from a location only its owner can modify. Remove the entry (chmod -a)."
            end
          end

          def verify_signature(path, status)
            return if status.zero?

            raise SecurityCheckError,
                  "'#{path}' is not validly signed by the HkdfGuard team (#{TEAM_ID}); code signature check failed " \
                  "with OSStatus #{status}."
          end

          # Mach-O reading. head is the file's first VERSION_READ_LIMIT bytes.

          def self.universal?(head) = head.bytesize >= 4 && FAT_MAGICS.include?(head.unpack1("N"))

          def self.library_version(head) = read_library(head)&.first

          # [version, dependency install names], or nil when head isn't a well-formed arm64 dylib.
          def self.read_library(head)
            return nil if head.bytesize < MACH_HEADER_64_SIZE

            magic, cpu, _subtype, _filetype, count, size = head.unpack("V6")
            return nil if magic != MACH_MAGIC_64 || cpu != CPU_TYPE_ARM64
            return nil if size > head.bytesize - MACH_HEADER_64_SIZE || count > size / 8

            read_commands(head.byteslice(MACH_HEADER_64_SIZE, size), count)
          end

          def self.read_commands(commands, count)
            version = nil
            dependencies = []
            at = 0
            count.times do
              return nil if commands.bytesize - at < 8

              id, size = commands.unpack("V2", offset: at)
              return nil if size < 8 || (size % 8).positive? || size > commands.bytesize - at

              command = commands.byteslice(at, size)
              if id == LC_ID_DYLIB
                return nil if size < DYLIB_COMMAND_SIZE

                version ||= command.unpack1("V", offset: 16)
              elsif LOAD_COMMANDS_NAMING_A_DYLIB.include?(id)
                return nil if size < DYLIB_COMMAND_SIZE

                name_at = command.unpack1("V", offset: 8)
                return nil if name_at < DYLIB_COMMAND_SIZE || name_at >= size

                dependencies << command.byteslice(name_at..).split("\0", 2).first.to_s.force_encoding(Encoding::UTF_8)
              end
              at += size
            end
            version && [version, dependencies]
          end
          private_class_method :read_commands

          def self.format_version(packed) = packed && "#{packed >> 16}.#{(packed >> 8) & 0xFF}.#{packed & 0xFF}"

          def self.parent_of(path)
            return nil if path == "/"

            trimmed = path.sub(%r{/+\z}, "")
            slash = trimmed.rindex("/")
            slash.nil? || slash.zero? ? "/" : trimmed[0, slash]
          end

          private

          def present?(path, probe, kind)
            errno = probe.call(path)
            return true if errno.zero?
            return false if [ENOENT, ENOTDIR].include?(errno)

            raise SecurityCheckError,
                  "Could not tell whether the #{kind} HkdfGuard native library '#{path}' exists (lstat failed with " \
                  "errno " \
                  "#{errno}); refusing to guess or to fall back to another location."
          end

          # In a root-owned, sticky directory only root can rename or remove what root owns.
          def sticky_admin_directory?(path, status)
            status.owner_id.zero? && status.sticky? && ADMINISTRATIVE_GROUPS.include?(status.group_id) &&
              SHARED_SYSTEM_DIRECTORIES.include?(path)
          end

          def changed_after_load(path)
            "'#{path}' changed between being verified and being loaded, so the library that was loaded may not be " \
              "the " \
              "one that was verified; it has been unloaded. If nothing was installing the HkdfGuard native library " \
              "at " \
              "the time, something running as this user is replacing it: code from the replacement may already have " \
              "run in this process."
          end

          def changed_during_verification(path)
            "'#{path}' changed while the HkdfGuard native library was being verified; refusing to load it. Try again " \
              "once nothing is installing it."
          end
        end
      end
    end
  end
end
