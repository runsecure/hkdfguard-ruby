# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Reserves what the Windows native library locks for its sessions, so opening a key doesn't fail
      # with MemoryProtectionFailed (-118).
      #
      # The Windows library locks each session's keys into RAM with VirtualLock: 28 KiB a session (each
      # key file, and each native ephemeral key), and 4 KiB more once per process. Windows bounds what a
      # process may lock by its minimum working set, which starts at 200 KiB - about six sessions in a
      # process that locks nothing else, fewer than the default SessionMaxSessions of 8. The library
      # never raises it itself, and under the default SessionRequireLockedMemory of 1 the session past
      # what fits is refused:
      #
      #   # SessionMaxSessions, plus the native ephemeral keys held at once
      #   HkdfGuard::Native::Interop::SessionMemory.reserve(8 + 2)
      #
      # Call it once, early in startup, before the first key ring is built. A process that holds no more
      # than two or three keys at once doesn't need it. Count every session the process holds at once:
      # each key file once per identity that uses it (up to SessionMaxSessions, 8 by default, at most
      # 64), plus each native ephemeral key it holds (up to SessionMaxWrappedSessions, 16 by default, at
      # most 256). Add room for anything else the process locks.
      #
      # On Linux and macOS it does nothing. There the library locks with mlock, bounded by the process's
      # RLIMIT_MEMLOCK, which the service's configuration sets (LimitMEMLOCK= in a systemd unit), not
      # the process.
      module SessionMemory
        # What the Windows library locks for one session.
        SESSION_BYTES = 28 * 1024
        # What the Windows library locks once per process, for its own keys.
        PROCESS_BYTES = 4 * 1024
        # The most sessions a process can hold: the policy ceilings of SessionMaxSessions and
        # SessionMaxWrappedSessions.
        MAX_SESSIONS = 64 + 256
        # QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE: limits Windows doesn't hold
        # the process to, as by default.
        SOFT_LIMITS = 0x2 | 0x8

        # What the Windows library locks for sessions held at once: 4 KiB plus 28 KiB each. Raises
        # ArgumentError unless sessions is an Integer from 1 to MAX_SESSIONS.
        def self.bytes_for(sessions)
          unless sessions.is_a?(Integer) && sessions.between?(1, MAX_SESSIONS)
            raise ArgumentError, "sessions must be an Integer from 1 to #{MAX_SESSIONS}, not #{sessions.inspect}."
          end

          PROCESS_BYTES + (SESSION_BYTES * sessions)
        end

        # On Windows, raises this process's maximum and then minimum working set by bytes_for(sessions)
        # (SetProcessWorkingSetSizeEx), keeping both limits soft, as they are by default: Windows doesn't
        # hold the process to them, and only locked pages are guaranteed to stay in RAM. Each call adds
        # to what earlier calls reserved. Elsewhere it does nothing, so cross-platform code can call it
        # unconditionally.
        #
        # Raising the working set needs the "Increase a process working set" right
        # (SeIncreaseWorkingSetPrivilege), which Windows grants to Users by default.
        #
        # sessions: the sessions the process holds at once - key files per identity, plus native
        # ephemeral keys. system: and platform: are for this gem's tests only, not public API.
        #
        # Raises ArgumentError for a sessions count bytes_for refuses, on every platform, and
        # InvalidOperationError when Windows refuses to read or raise the working set, having changed
        # nothing.
        def self.reserve(sessions, system: Windows::System.new, platform: Platform.current)
          more = bytes_for(sessions)
          return unless platform == :windows

          minimum, maximum, flags = system.working_set || raise(refused(system, "GetProcessWorkingSetSizeEx"))
          # The maximum first: a minimum above the maximum is refused.
          unless system.set_working_set(minimum, maximum + more, SOFT_LIMITS)
            raise refused(system, "SetProcessWorkingSetSizeEx")
          end
          return if system.set_working_set(minimum + more, maximum + more, SOFT_LIMITS)

          error = refused(system, "SetProcessWorkingSetSizeEx")
          # Put the maximum back, so a refused call changes nothing.
          system.set_working_set(minimum, maximum, flags)
          raise error
        end

        # The error for function's failure, read from Windows' last error before anything else runs.
        def self.refused(system, function)
          InvalidOperationError.new("#{function} could not raise the working set for the native library's " \
                                    "locked session memory (Windows error #{system.last_error}).")
        end
        private_class_method :refused
      end
    end
  end
end
