# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      module Linux
        # The Linux calls the loader makes. File status, links and reads come from Ruby itself;
        # dladdr, dlopen and dlinfo from the C library this process already runs on, found through
        # the process's own global symbol scope - nothing is searched for by name.
        # Thin bindings: the policy they feed is Linux::Loader's, tested on every platform with a fake.
        # These run only on Linux, so no other platform's coverage counts them.
        # :nocov:
        class System
          RTLD_NOW = 0x2
          RTLD_LAZY = 0x1
          RTLD_NOLOAD = 0x4
          RTLD_LOCAL = 0
          RTLD_DI_LINKMAP = 2
          POINTER = Fiddle::SIZEOF_VOIDP

          def architecture = RbConfig::CONFIG["host_cpu"]
          def env(name) = ENV.fetch(name, nil)

          # 0 when something is at path, else lstat's errno.
          def probe(path)
            File.lstat(path)
            0
          rescue SystemCallError => e
            e.errno
          end

          # path's FileStatus, nil when nothing is there; raises IOError when it can't be examined.
          def status(path)
            FileStatus.from_stat(File.lstat(path))
          rescue Errno::ENOENT, Errno::ENOTDIR
            nil
          rescue SystemCallError => e
            raise IOError, "lstat('#{path}') failed with errno #{e.errno}."
          end

          def read_link(path)
            File.readlink(path)
          rescue SystemCallError
            nil
          end

          # /proc/self/environ: the environment the process started with, as the dynamic linker read it.
          # Read when this file is required: the block can later be overwritten (Process.setproctitle,
          # $0 =) or become unreadable (prctl(PR_SET_DUMPABLE, 0), a privilege drop).
          def self.read_initial_environment
            File.binread("/proc/self/environ").freeze
          rescue SystemCallError, IOError
            nil
          end
          STARTUP_ENVIRONMENT = RUBY_PLATFORM.include?("linux") ? read_initial_environment : nil

          # The block read when this file was required; if that failed, read now. nil when it can't be.
          def initial_environment = STARTUP_ENVIRONMENT || self.class.read_initial_environment

          # Exactly count bytes at offset, or nil when the file is shorter.
          def read_at(path, offset, count)
            File.open(path, "rb") do |file|
              bytes = file.pread(count, offset)
              bytes.bytesize == count ? bytes : nil
            end
          rescue EOFError
            nil
          end

          # At most limit bytes of path's contents.
          def read_file(path, limit) = File.open(path, "rb") { |file| file.read(limit) || "".b }

          # rpm's answer, up to RPM_OUTPUT_LIMIT bytes, to which installed package owns path, as
          # PackageVersion::RPM_QUERY_FORMAT; nil when rpm can't be started, fails, doesn't answer in time
          # or prints more. Run directly, no shell, with an environment of its own (no PATH, no HOME, so no
          # ~/.rpmmacros, nothing of this process's) and nothing on its standard input.
          def query_package_owner(rpm, path)
            arguments = [rpm, "--query", "--file", "--queryformat", PackageVersion::RPM_QUERY_FORMAT, "--", path]
            IO.pipe do |out_read, out_write|
              pid = Process.spawn({ "LC_ALL" => "C" }, *arguments, unsetenv_others: true, in: File::NULL,
                                                                   out: out_write, err: File::NULL, close_others: true)
              out_write.close
              reader = Thread.new { out_read.read(RPM_OUTPUT_LIMIT + 1).tap { out_read.close } }
              status = await(pid)
              output = reader.value.to_s
              output if status&.success? && output.bytesize <= RPM_OUTPUT_LIMIT
            end
          rescue SystemCallError
            nil
          end
          RPM_OUTPUT_LIMIT = 64 * 1024

          # Runs "interpreter --list library" - directly, no shell - with exactly environment, and
          # returns what it printed. Raises SecurityCheckError when it can't start, fails or times out.
          def list_dependencies(interpreter, library, environment)
            output = +""
            errors = +""
            status = nil
            IO.pipe do |out_read, out_write|
              IO.pipe do |err_read, err_write|
                pid = Process.spawn(environment, interpreter, "--list", library, unsetenv_others: true,
                                                                                 in: File::NULL, out: out_write,
                                                                                 err: err_write, close_others: true)
                out_write.close
                err_write.close
                readers = [Thread.new { output << out_read.read }, Thread.new { errors << err_read.read }]
                status = wait(pid, library)
                readers.each(&:join)
              end
            end
            return output if status.success?

            raise SecurityCheckError,
                  "The dynamic linker could not say what '#{library}' would load (exit status " \
                  "#{status.exitstatus}: #{errors.strip}); refusing to load it."
          rescue SystemCallError => e
            raise SecurityCheckError,
                  "The dynamic linker '#{interpreter}' could not be started to say what '#{library}' would load: " \
                  "#{e.message}"
          end

          def open_library(path) = Fiddle::Handle.new(path, RTLD_NOW | RTLD_LOCAL)

          def close_library(handle)
            handle.close
          rescue Fiddle::DLError
            nil
          end

          # The file holding handle's export, as dladdr reports it; nil without the export.
          def image_path(handle, export)
            address = handle.sym(export)
            info = Fiddle::Pointer.malloc(POINTER * 4, Fiddle::RUBY_FREE)
            return nil if function("dladdr", [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP]).call(address, info).zero?

            name = Fiddle::Pointer.new(info[0, POINTER].unpack1("J"))
            name.null? ? nil : name.to_s.force_encoding(Encoding::UTF_8)
          rescue Fiddle::DLError
            nil
          end

          # The path of the already-loaded object soname is bound to, or nil when none is.
          def loaded_path_of(soname)
            handle = function("dlopen", [Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_VOIDP)
                     .call(soname, RTLD_LAZY | RTLD_NOLOAD)
            return nil if handle.null?

            begin
              map = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
              dlinfo = function("dlinfo", [Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP])
              return nil unless dlinfo.call(handle, RTLD_DI_LINKMAP, map).zero?

              link_map = map[0, POINTER].unpack1("J")
              return nil if link_map.zero?

              # struct link_map: l_addr, l_name, ... - l_name is the second pointer.
              name = Fiddle::Pointer.new(Fiddle::Pointer.new(link_map)[POINTER, POINTER].unpack1("J"))
              name.null? ? nil : name.to_s.force_encoding(Encoding::UTF_8)
            ensure
              # RTLD_NOLOAD still took a reference; give it back.
              function("dlclose", [Fiddle::TYPE_VOIDP]).call(handle)
            end
          end

          private

          def wait(pid, library)
            await(pid) or
              raise SecurityCheckError,
                    "The dynamic linker did not say within #{Loader::LISTING_TIMEOUT} seconds what '#{library}' " \
                    "would load; refusing to load it."
          end

          # pid's exit status; nil, having killed it, when it outlives LISTING_TIMEOUT.
          def await(pid)
            deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + Loader::LISTING_TIMEOUT
            loop do
              _, status = Process.waitpid2(pid, Process::WNOHANG)
              return status if status

              if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
                Process.kill(:KILL, pid)
                Process.waitpid2(pid)
                return nil
              end
              sleep 0.01
            end
          end

          def function(name, arguments, result = Fiddle::TYPE_INT)
            @functions ||= {}
            @functions[name] ||= Fiddle::Function.new(Fiddle::Handle::DEFAULT[name], arguments, result)
          end
        end
        # :nocov:
      end
    end
  end
end
