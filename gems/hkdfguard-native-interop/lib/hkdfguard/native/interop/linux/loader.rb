# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Linux: the library is loaded from its package's install location and nowhere else.
      module Linux
        # Verifies and opens libhkdfguard.so.1. The library receives every plaintext DEK on unwrap and
        # chooses every "random" DEK on generate-and-wrap, and the tpm2-tss library it loads receives
        # every ECDH shared secret, so loading an impostor of either would hand over every key.
        #
        # 1. Location: the Debian multiarch directory if the file is there, otherwise /usr/lib64 (RPM).
        #    Only "nothing is there" moves on; a path that can't be examined is refused.
        # 2. Path integrity: every directory walked through, every symbolic link followed, and the file
        #    itself owned by root and writable by neither group nor others. Links are followed one
        #    component at a time, each checked where it lies. Linux has no platform code signature:
        #    a release is verified with Sigstore/cosign when the package is installed, so path
        #    integrity is what this loader enforces.
        # 3. Version: the library must be at least MINIMUM_LIBRARY_VERSION, by the version it states in its
        #    own ELF note, or, for a release before 0.9.5, which has none, by its installed package's: as
        #    dpkg records libhkdfguard1, or else as rpm reports the package that owns the file
        #    (PackageVersion) - checked before dlopen, so an older release's code never runs here. A
        #    library with neither is refused.
        # 4. Environment: every LD_LIBRARY_PATH directory and every path-named LD_PRELOAD or LD_AUDIT
        #    object, in the environment the process started with (/proc/self/environ, read when this
        #    gem is required) and the current one, must pass the same checks; none may be relative,
        #    empty or use $ORIGIN-style tokens. A startup environment that can't be read, or doesn't
        #    read as NAME=value entries, refuses: the current one alone isn't what the linker used.
        #    The executable's DT_RPATH, which glibc searches before LD_LIBRARY_PATH for everything
        #    the library pulls in (unless the executable also has DT_RUNPATH), is checked the same
        #    way, its $ORIGIN taken as the executable's directory.
        # 5. What would be loaded: the process's own dynamic linker (its PT_INTERP, itself checked),
        #    in list mode (ld.so --list, as ldd uses), says where it would find every object the
        #    library pulls in; list mode runs none of their code, and every path must pass the checks.
        # 6. What was loaded: after dlopen, dladdr must place the library's export in the verified
        #    file, and every object in its DT_NEEDED closure must be bound to a file that passes the
        #    checks. On failure the library is unloaded.
        # Any failed check raises; there is deliberately no fallback and no override.
        class Loader
          FILE_NAME = "libhkdfguard.so.1"
          LIB64_DIRECTORY = "/usr/lib64"
          PROBE_EXPORT = "hkdfguard_wrap_dek"
          LIBRARY_PATH_VARIABLE = "LD_LIBRARY_PATH"
          PRELOAD_VARIABLE = "LD_PRELOAD"
          AUDIT_VARIABLE = "LD_AUDIT"
          VARIABLES = [LIBRARY_PATH_VARIABLE, PRELOAD_VARIABLE, AUDIT_VARIABLE].freeze
          # The kernel's own limit on symbolic links followed in one lookup.
          MAX_SYMBOLIC_LINKS = 40
          LISTING_TIMEOUT = 30
          EXECUTABLE = "/proc/self/exe"
          # $ORIGIN or ${ORIGIN}, as glibc reads them: the name ends at the first character that
          # can't continue an identifier.
          ORIGIN_TOKEN = /\$(?:ORIGIN(?![A-Za-z0-9_])|\{ORIGIN\})/
          RPATH_LABEL = "This process's executable's DT_RPATH"
          RPATH_REMEDY = "Run a Ruby built without DT_RPATH (or with DT_RUNPATH, which glibc doesn't search " \
                         "for a loaded library's dependencies), or make it a location only root can modify."
          ENOENT = 2
          ENOTDIR = 20
          TRIPLETS = { "x86_64" => "x86_64-linux-gnu", "amd64" => "x86_64-linux-gnu", "x64" => "x86_64-linux-gnu",
                       "aarch64" => "aarch64-linux-gnu", "arm64" => "aarch64-linux-gnu" }.freeze

          # system: the OS calls (Linux::System, or a fake).
          def initialize(system)
            @system = system
          end

          # Verifies and opens the library: a LoadedLibrary, its version the one it states or else its package's.
          def load
            chosen = choose_path(self.class.candidate_paths(@system.architecture), @system.method(:probe))
            path = resolve_trusted(chosen, :regular_file)
            version = verify_version(path, chosen)
            initial = startup_environment(@system.initial_environment)
            verify_environment(read_environment(@system.method(:env), initial)) do |location, type|
              resolve_trusted(location, type, allow_missing: true)
            end
            verify_executable_search_path
            verify_before_loading(path, initial)
            handle = @system.open_library(path)
            begin
              loaded = @system.image_path(handle, PROBE_EXPORT)
              verify_loaded_image(path, loaded && trusted(loaded))
              verify_dependencies(path, lambda { |file|
                Elf.read_needed(file, reader(file))
              }, @system.method(:loaded_path_of))
            rescue StandardError
              @system.close_library(handle)
              raise
            end
            LoadedLibrary.new(handle: handle, path: path, version: version)
          end

          # Where the package may have installed the library for a process of architecture, in order.
          def self.candidate_paths(architecture)
            triplet = TRIPLETS.fetch(architecture) do
              raise PlatformNotSupportedError,
                    "The HkdfGuard native KMS library is built for x64 and arm64 Linux only; this process is " \
                    "#{architecture}."
            end
            ["/usr/lib/#{triplet}/#{FILE_NAME}", "#{LIB64_DIRECTORY}/#{FILE_NAME}"]
          end

          # The first candidate that exists: probe answers 0 or the errno, so "can't look" is never
          # taken for "not there".
          def choose_path(candidates, probe)
            candidates.each do |candidate|
              errno = probe.call(candidate)
              return candidate if errno.zero?
              next if [ENOENT, ENOTDIR].include?(errno)

              raise SecurityCheckError,
                    "Could not tell whether the HkdfGuard native library '#{candidate}' exists (statx failed with " \
                    "errno #{errno}); refusing to guess or to fall back to another location."
            end
            raise NativeLibraryNotFoundError,
                  "The HkdfGuard native KMS library is not installed. Install the libhkdfguard1 package " \
                  "(hkdfguard-libs on RPM distributions); it is loaded only from " \
                  "#{candidates.map { "'#{_1}'" }.join(' or ')}."
          end

          # The version of the library at path (found at chosen), major.minor.patch: the one it states
          # itself, or, for a release too old to, its package's. One too old, or that can't be told, is
          # refused.
          def verify_version(path, chosen)
            stated = begin
              Elf.read_version_note(path, reader(path))
            rescue SystemCallError, IOError => e
              raise SecurityCheckError, "Could not read the version '#{path}' states: #{e.message}"
            end
            stated ? PackageVersion.require_stated(path, stated) : verify_package_version(path, chosen)
          end

          # The version of the package that installed path, major.minor.patch: dpkg's record, or where
          # dpkg has none, rpm's, asked about path and then about chosen, where it was found, when that
          # differs. An older release than MINIMUM_LIBRARY_VERSION, or none on record, is refused.
          def verify_package_version(path, chosen)
            architecture = PackageVersion.architecture(@system.architecture)
            version = PackageVersion.installed(read_package_status, PackageVersion::PACKAGE, architecture) ||
                      rpm_version([path, chosen].uniq)
            PackageVersion.require_minimum(path, architecture, version)
          end

          # dpkg's status file, checked as the library's path is: "" on a host without one.
          def read_package_status
            path = resolve_trusted(PackageVersion::STATUS_PATH, :regular_file, allow_missing: true)
            return "" if path.nil?

            status = begin
              @system.read_file(path, PackageVersion::STATUS_LIMIT + 1)
            rescue SystemCallError, IOError => e
              raise SecurityCheckError, "Could not read '#{path}' to find the installed #{PackageVersion::PACKAGE} " \
                                        "package's version: #{e.message}"
            end
            return status if status.bytesize <= PackageVersion::STATUS_LIMIT

            raise SecurityCheckError,
                  "'#{path}' is larger than #{PackageVersion::STATUS_LIMIT} bytes; refusing to read it to find the " \
                  "installed #{PackageVersion::PACKAGE} package's version."
          end

          # The version rpm gives for the package owning the first of paths that one of the library's own
          # packages owns. nil on a host with no rpm, or when none does or rpm fails; an rpm that fails
          # the path checks refuses the load.
          def rpm_version(paths)
            rpm = resolve_trusted(PackageVersion::RPM_PATH, :regular_file, allow_missing: true)
            return nil if rpm.nil?

            paths.each do |path|
              output = @system.query_package_owner(rpm, path)
              version = output && PackageVersion.owner_version(output)
              return version if version
            end
            nil
          end

          # Resolves path as the kernel would, checking everything it passes through: every directory
          # and the final object owned by root and writable by neither group nor others, every symbolic
          # link owned by root (its target then resolved and checked in turn). Returns the resolved
          # path, which holds no symbolic link. With allow_missing, a missing component returns nil:
          # everything up to it was checked, so only root could create what is missing.
          def resolve_trusted(path, expected_type, allow_missing: false)
            require_trusted_root(path)
            pending = path.split("/", -1).reverse
            resolved = "/"
            resolved_type = :directory
            links = 0
            until pending.empty?
              name = pending.pop
              next if name.empty? || name == "."
              unless resolved_type == :directory
                raise SecurityCheckError,
                      "'#{path}' runs through '#{resolved}', which is not a directory."
              end

              if name == ".."
                # resolved never holds a symbolic link, so its parent is its lexical parent.
                resolved = self.class.parent_of(resolved)
                next
              end

              candidate = resolved == "/" ? "/#{name}" : "#{resolved}/#{name}"
              status = @system.status(candidate)
              if status.nil?
                return nil if allow_missing

                raise SecurityCheckError, "'#{candidate}' does not exist (resolving '#{path}')."
              end

              if status.type == :symbolic_link
                links += 1
                target = follow_link(path, candidate, status, links)
                resolved = "/" if target.start_with?("/")
                pending.concat(target.split("/", -1).reverse)
                next
              end

              require_root_controlled(candidate, status)
              resolved = candidate
              resolved_type = status.type
            end
            return resolved if resolved_type == expected_type

            raise SecurityCheckError,
                  "'#{path}' resolves to '#{resolved}', which is a #{describe(resolved_type)}, not a " \
                  "#{describe(expected_type)}."
          end

          def self.parent_of(path)
            slash = path.rindex("/")
            slash.nil? || slash.zero? ? "/" : path[0, slash]
          end

          # path is absolute, and "/" itself is owned by root and writable only by root.
          def require_trusted_root(path)
            unless path.start_with?("/")
              raise SecurityCheckError,
                    "'#{path}' is not an absolute path; the HkdfGuard native library and its dependencies are only " \
                    "trusted at absolute paths."
            end
            root = @system.status("/") or raise SecurityCheckError, "'/' could not be examined."
            require_root_controlled("/", root)
          end

          # The target of candidate, a symbolic link met while resolving path: links owned by root only,
          # at most MAX_SYMBOLIC_LINKS of them.
          def follow_link(path, candidate, status, links)
            if status.owner_id != 0
              raise SecurityCheckError,
                    "'#{candidate}' is a symbolic link owned by uid #{status.owner_id}; only links owned by root " \
                    "are followed (resolving '#{path}')."
            end
            if links > MAX_SYMBOLIC_LINKS
              raise SecurityCheckError, "'#{path}' follows more than #{MAX_SYMBOLIC_LINKS} symbolic " \
                                        "links."
            end

            @system.read_link(candidate) or
              raise SecurityCheckError, "'#{candidate}' could not be read as a symbolic link."
          end

          # The [name, value] entries of /proc/self/environ's block, each NAME=value and terminated by
          # NUL. Anything else - no block, an empty entry, an entry with no name - is what's left when
          # the block was overwritten (Process.setproctitle, $0 =) or couldn't be read, and refuses.
          def startup_environment(block)
            if block.nil?
              raise SecurityCheckError,
                    "Could not read the environment this process started with (/proc/self/environ), so where the " \
                    "dynamic linker was told to load from can't be checked; refusing to load the HkdfGuard native " \
                    "library."
            end
            return [] if block.empty?

            entries = block.b.split("\0", -1)
            return entries[0..-2].map { _1.split("=", 2) } if entries.last.empty? && entries[0..-2].all?(/\A[^=]+=/)

            raise SecurityCheckError,
                  "The environment this process started with (/proc/self/environ) doesn't read as NAME=value " \
                  "entries; it was overwritten (by Process.setproctitle or $0 =, before the HkdfGuard gems were " \
                  "required). Refusing to load the HkdfGuard native library: require it before changing the " \
                  "process title."
          end

          # Every value each dynamic-linker variable has had: in the environment the process started
          # with (initial, startup_environment's entries) and in the current one. A value of one of these
          # that isn't UTF-8 is refused rather than checked: a lossy decoding would name some other path.
          def read_environment(current, initial)
            values = VARIABLES.to_h { [_1, []] }
            initial.each do |name, value|
              next unless values.key?(name)

              text = value.force_encoding(Encoding::UTF_8)
              unless text.valid_encoding?
                raise SecurityCheckError,
                      "#{name} was set, when this process started, to a value that isn't valid UTF-8, so the " \
                      "locations the dynamic linker could load the HkdfGuard native library's dependencies from " \
                      "can't be checked. Start the process without it, or with a UTF-8 path."
              end
              values[name] << text
            end
            VARIABLES.each do |name|
              value = current.call(name)
              values[name] << value if value && !values[name].include?(value)
            end
            values
          end

          # Requires every location the dynamic-linker variables could make it load from to pass the
          # path checks. Yields (location, type) to resolve it, missing locations allowed.
          def verify_environment(environment, &resolve)
            environment.fetch(LIBRARY_PATH_VARIABLE, []).each do |value|
              # An empty LD_LIBRARY_PATH is ignored; an empty entry within one is the working directory.
              next if value.empty?

              value.split(/[:;]/, -1).each do |entry|
                if entry.empty?
                  raise untrusted(LIBRARY_PATH_VARIABLE, value,
                                  "an empty entry, which means the working directory")
                end

                verify_location(LIBRARY_PATH_VARIABLE, value, entry, :directory, &resolve)
              end
            end
            # A bare name is found by the same search as any dependency, which the check above covers.
            { PRELOAD_VARIABLE => /[ :]/, AUDIT_VARIABLE => /:/ }.each do |variable, separators|
              environment.fetch(variable, []).each do |value|
                value.split(separators).reject(&:empty?).each do |entry|
                  if entry.include?("/") || entry.include?("$")
                    verify_location(variable, value, entry, :regular_file,
                                    &resolve)
                  end
                end
              end
            end
          end

          # The environment the dynamic linker's list mode runs with: the LD_LIBRARY_PATH and
          # LD_PRELOAD the process started with - what dlopen uses - and nothing else. LD_AUDIT is left
          # out: an audit module is code the list run would execute. The last value of a repeated
          # variable wins, as in the dynamic linker. initial: startup_environment's entries.
          def listing_environment(initial)
            names = [LIBRARY_PATH_VARIABLE, PRELOAD_VARIABLE]
            initial.each_with_object({}) do |(name, value), environment|
              next unless names.include?(name)

              text = value.force_encoding(Encoding::UTF_8)
              unless text.valid_encoding?
                raise SecurityCheckError,
                      "#{name} in this process's startup environment is not valid UTF-8, so the dynamic linker can't " \
                      "be asked what it would load under it; refusing to load the HkdfGuard native library."
              end
              environment[name] = text
            end
          end

          # Asks this process's own dynamic linker, in list mode, where it would find everything library
          # pulls in, and requires each of those files to pass the path checks - before dlopen.
          def verify_before_loading(library, initial)
            begin
              interpreter = Elf.read_interpreter("/proc/self/exe", reader("/proc/self/exe"))
            rescue SecurityCheckError, SystemCallError, IOError => e
              raise SecurityCheckError, "Could not read which dynamic linker this process runs under: #{e.message}"
            end
            if interpreter.nil?
              raise SecurityCheckError,
                    "This process has no dynamic linker (a statically linked executable), so it can't be asked " \
                    "what '#{library}' would load; refusing to load it."
            end

            begin
              trusted_interpreter = trusted(interpreter)
            rescue SecurityCheckError, SystemCallError, IOError => e
              raise SecurityCheckError,
                    "This process's dynamic linker '#{interpreter}' is not trusted, so it can't be asked what " \
                    "'#{library}' would load: #{e.message}"
            end
            output = @system.list_dependencies(trusted_interpreter, library, listing_environment(initial))
            verify_listing(library, parse_listing(library, output))
          end

          # Requires every directory in the executable's DT_RPATH to pass the path checks, missing ones
          # allowed: glibc searches them, before LD_LIBRARY_PATH, for everything the library pulls in,
          # and for what that loads by name later. A DT_RUNPATH beside it makes glibc ignore it; a
          # DT_RUNPATH alone isn't searched for a dlopened library's dependencies.
          def verify_executable_search_path
            begin
              dynamic = Elf.read_dynamic(EXECUTABLE, reader(EXECUTABLE))
            rescue SecurityCheckError, SystemCallError, IOError => e
              raise SecurityCheckError, "Could not read this process's executable's library search path: #{e.message}"
            end
            rpath = dynamic[:rpath]
            return if rpath.nil? || dynamic[:runpath]

            rpath.split(":", -1).each do |entry|
              raise untrusted_rpath(rpath, "an empty entry, which means the working directory") if entry.empty?

              location = entry.gsub(ORIGIN_TOKEN) { executable_directory }
              verify_location(RPATH_LABEL, rpath, location, :directory, RPATH_REMEDY) do |path, type|
                resolve_trusted(path, type, allow_missing: true)
              end
            end
          end

          # Every file path in ld.so --list's output, in order. Its lines are "\tname => /path (0x...)",
          # "\t/path (0x...)" (the linker and preloaded objects), "\tname (0x...)" (the vDSO, which has
          # no file) and, on arm64, a first "\t(0x...)" with no name (the listed object itself). A name
          # it couldn't find, or any line in another form, refuses: what can't be read can't be checked.
          def parse_listing(library, output)
            not_found = " => not found"
            output.split("\n").map(&:strip).reject(&:empty?).filter_map do |line|
              next if line.match?(/\A\(0x\h+\)\z/)

              if line.end_with?(not_found)
                raise SecurityCheckError,
                      "The dynamic linker can't find '#{line.delete_suffix(not_found)}', which '#{library}' needs; " \
                      "refusing to load it."
              end
              open = line.rindex(" (0x")
              unless open && line.end_with?(")")
                raise SecurityCheckError,
                      "The dynamic linker's list of what '#{library}' would load has a line this loader doesn't " \
                      "understand ('#{line}'); refusing to load it."
              end
              entry = line[0, open]
              arrow = entry.index(" => ")
              entry = entry[(arrow + 4)..] if arrow
              next entry if entry.start_with?("/")
              next if !entry.include?("/") && !entry.include?(" ") # the vDSO: in the kernel, not a file

              raise SecurityCheckError,
                    "The dynamic linker would load '#{entry}' for '#{library}', which is not an absolute path; " \
                    "refusing to load it."
            end
          end

          # Requires every path the dynamic linker's list mode reported to pass the path checks.
          def verify_listing(library, paths)
            paths.each do |path|
              trusted(path)
            rescue SecurityCheckError, SystemCallError, IOError => e
              raise SecurityCheckError,
                    "Loading '#{library}' would also load '#{path}', which is not trusted; nothing was loaded: " \
                    "#{e.message}"
            end
          end

          # Requires the file the dynamic linker reports having loaded to be the one verified.
          def verify_loaded_image(expected, loaded)
            if loaded.nil?
              raise SecurityCheckError,
                    "The library loaded for '#{expected}' has no '#{PROBE_EXPORT}' export, or the dynamic linker " \
                    "cannot say where it came from; it is not the HkdfGuard native library and has been unloaded."
            end
            return if loaded == expected

            raise SecurityCheckError,
                  "The dynamic linker bound '#{expected}' to '#{loaded}', a different file; it has been unloaded and " \
                  "the HkdfGuard native library was not loaded."
          end

          # Walks the library's dependency closure - each file's DT_NEEDED names, then theirs - and
          # requires every one to be bound to a trusted file. loaded_path_of: the path of the loaded
          # object a name is bound to, or nil.
          def verify_dependencies(library, read_needed, loaded_path_of)
            visited = [library]
            pending = [library]
            until pending.empty?
              file = pending.shift
              read_needed.call(file).each do |name|
                loaded = loaded_path_of.call(name) or
                  raise SecurityCheckError,
                        "'#{file}' depends on '#{name}', but no loaded object answers to that name; cannot tell " \
                        "where it came from."
                begin
                  resolved = trusted(loaded)
                rescue SecurityCheckError, SystemCallError, IOError => e
                  raise SecurityCheckError,
                        "The HkdfGuard native library's dependency '#{name}' (needed by '#{file}') was loaded from " \
                        "'#{loaded}', which is not trusted: #{e.message}"
                end
                next if visited.include?(resolved)

                visited << resolved
                pending << resolved
              end
            end
          end

          private

          def trusted(path) = resolve_trusted(path, :regular_file)

          def reader(path) = ->(offset, count) { @system.read_at(path, offset, count) }

          def require_root_controlled(path, status)
            if status.owner_id != 0
              raise SecurityCheckError,
                    "'#{path}' is owned by uid #{status.owner_id}; the HkdfGuard native library and its dependencies " \
                    "are only trusted in locations owned by root."
            end
            return unless status.group_write? || status.other_write?

            raise SecurityCheckError,
                  "'#{path}' is writable by its group or by every user; the HkdfGuard native library and its " \
                  "dependencies are only trusted in locations only root can modify."
          end

          def verify_location(variable, value, entry, type,
                              remedy = "Remove it from #{variable}, or make it a location only root can modify.")
            if entry.include?("$")
              raise untrusted(variable, value, "'#{entry}', which uses a dynamic string token ($ORIGIN, $LIB or " \
                                               "$PLATFORM) that can't be checked in advance")
            end
            unless entry.start_with?("/")
              raise untrusted(variable, value,
                              "'#{entry}', which is relative to the working directory")
            end

            begin
              yield entry, type
            rescue SecurityCheckError, SystemCallError, IOError => e
              raise SecurityCheckError,
                    "#{variable} ('#{value}') names '#{entry}', which the dynamic linker could load the HkdfGuard " \
                    "native library's dependencies from: #{e.message} #{remedy}"
            end
          end

          # The directory holding the executable, what $ORIGIN means in its DT_RPATH.
          def executable_directory
            @executable_directory ||= begin
              path = @system.read_link(EXECUTABLE)
              unless path&.start_with?("/")
                raise SecurityCheckError,
                      "This process's executable's DT_RPATH uses $ORIGIN, but where the executable is can't be read " \
                      "from #{EXECUTABLE}; refusing to load the HkdfGuard native library."
              end
              self.class.parent_of(path)
            end
          end

          def untrusted_rpath(rpath, what) = untrusted(RPATH_LABEL, rpath, what)

          def untrusted(variable, value, what)
            SecurityCheckError.new("#{variable} ('#{value}') contains #{what}; the dynamic linker could load the " \
                                   "HkdfGuard native library's dependencies from there. Refusing to load it.")
          end

          # Never a symbolic link: resolve_trusted always follows them.
          def describe(type) = { directory: "directory", regular_file: "regular file" }.fetch(type, "special file")
        end
      end
    end
  end
end
