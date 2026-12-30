# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # The Windows calls TrustedFile makes, on top of Native::Interop's Windows bindings (owner and
    # ACL reads, reparse points, account names): the full path, the drive type, an open that shares
    # reading only, the opened file's final path and its own security, and reads through the handle.
    # Thin bindings: the policy they feed is WindowsChecks', tested on every platform.
    # These run only on Windows, so no other platform's coverage counts them.
    # :nocov:
    class WindowsSystem < Native::Interop::Windows::System
      GENERIC_READ = 0x8000_0000
      FILE_SHARE_READ = 0x1
      OPEN_EXISTING = 3
      FILE_FLAG_SEQUENTIAL_SCAN = 0x0800_0000
      INVALID_HANDLE = (1 << (POINTER * 8)) - 1
      DRIVE_TYPES = %w[Unknown NoRootDirectory Removable Fixed Network CDRom Ram].freeze
      NOT_FOUND = [2, 3].freeze # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
      ACCESS_DENIED = 5
      SHARING_VIOLATION = 32

      # A file opened through CreateFileW, read as IO#read reads.
      class OpenFile
        # The Fiddle types WindowsSystem inherits: a nested class's constant lookup doesn't reach its
        # enclosing class's superclass, so they are named here.
        P = WindowsSystem::P
        U = WindowsSystem::U
        I = WindowsSystem::I

        attr_reader :handle

        def initialize(system, handle)
          @system = system
          @handle = handle
        end

        # Up to length bytes into buffer, as IO#read(length, buffer) does: nil at the end of the file.
        # An empty buffer is kept as it is, so the capacity the caller allocated is used and appending
        # never moves the contents and leaves a copy behind. What passes through chunk, and the String
        # each read is appended from, is zeroed whether the read succeeds or raises.
        def read(length, buffer)
          unless buffer.empty?
            ArrayUtility.zero_memory(buffer)
            buffer.clear
          end
          size = [length, 1].max
          chunk = Fiddle::Pointer.malloc(size, Fiddle::RUBY_FREE)
          read = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
          begin
            while buffer.bytesize < length
              wanted = length - buffer.bytesize
              if @system.call("kernel32", "ReadFile", [P, P, U, P, P], I, @handle, chunk, wanted, read, nil).zero?
                raise IOError, "Could not read the file (error #{Fiddle.win32_last_error})."
              end

              count = read[0, 4].unpack1("V")
              break if count.zero?

              append(buffer, chunk, count)
            end
          ensure
            chunk[0, size] = "\0" * size
          end
          buffer.empty? && length.positive? ? nil : buffer
        end

        def close = @system.call("kernel32", "CloseHandle", [P], I, @handle)

        private

        def append(buffer, chunk, count)
          piece = chunk[0, count]
          buffer << piece
        ensure
          ArrayUtility.zero_memory(piece) if piece
        end
      end

      def full_path(path)
        buffer = Fiddle::Pointer.malloc(MAX_MODULE_PATH * 2, Fiddle::RUBY_FREE)
        length = call("kernel32", "GetFullPathNameW", [P, U, P, P], U, wide(path), MAX_MODULE_PATH, buffer, nil)
        if length.zero? || length >= MAX_MODULE_PATH
          raise IOError,
                "Could not make '#{path}' a full path (error #{last_error})."
        end

        utf8(buffer[0, length * 2])
      end

      # .NET's DriveType name for the drive full_path's root ("C:\") names.
      def drive_type(full_path)
        DRIVE_TYPES.fetch(call("kernel32", "GetDriveTypeW", [P], U, wide(full_path[0, 3])), "Unknown")
      end

      # Opens full_path for reading, sharing it for reading only: refused while another process has
      # it open for writing, and no one can open it for writing while this is open.
      def open(full_path)
        handle = call("kernel32", "CreateFileW", [P, U, U, P, U, U, P], P, wide(full_path), GENERIC_READ,
                      FILE_SHARE_READ, nil, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nil).to_i & INVALID_HANDLE
        # Fiddle::Pointer#to_i is signed: INVALID_HANDLE_VALUE comes back as -1, hence the mask.
        return OpenFile.new(self, handle) unless handle == INVALID_HANDLE

        error = last_error
        raise FileNotFoundError.new("Could not find file '#{full_path}'.", path: full_path) if NOT_FOUND.include?(error)
        raise UnauthorizedAccessError, "Access to the path '#{full_path}' is denied." if error == ACCESS_DENIED
        if error == SHARING_VIOLATION
          raise IOError,
                "The process cannot access the file '#{full_path}' because it is being used by another process."
        end

        raise IOError, "Could not open '#{full_path}' (error #{error})."
      end

      # The path of the file the handle refers to, every link, junction, mount point and substituted
      # drive resolved (\\?\C:\...).
      def final_path(file)
        size = 512
        loop do
          buffer = Fiddle::Pointer.malloc(size * 2, Fiddle::RUBY_FREE)
          length = call("kernel32", "GetFinalPathNameByHandleW", [P, P, U, U], U, file.handle, buffer, size, 0)
          raise IOError, "Could not read the opened file's final path (error #{last_error})." if length.zero?
          return utf8(buffer[0, length * 2]) if length < size

          size = length
        end
      end

      def file_security(file, path) = handle_security(file.handle, path)
    end
    # :nocov:
  end
end
