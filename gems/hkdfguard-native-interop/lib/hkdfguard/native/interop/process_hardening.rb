# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Opt-in hardening of the whole process, through hkdfguard_harden_process_with_flags. DEKs pass
      # through this process's memory, so a crash dump, or another process of the same user attaching
      # a debugger or reading its memory, could recover them. The native library never does this on
      # its own: it changes process-wide state the application owns.
      #
      # - Windows: crash reports leave out the heap, and only SYSTEM may read or write the process's
      #   memory, inject threads or duplicate its handles. Call it early, before starting threads.
      # - Linux: the core dump limit is set to zero and the dumpable flag cleared, which also stops
      #   ptrace and /proc/<pid>/mem access by other processes of the same user.
      # - macOS: core dumps are disabled and debugger attachment is denied; the host executable's
      #   code signature decides whether code injection is possible.
      #
      # Debuggers and crash dumps stop working for the application. Call it once, early, and after
      # any privilege drop. It is a same-user barrier: it does not stop administrators, root, SYSTEM
      # or the kernel, and it does not keep memory out of swap or hibernation files.
      module ProcessHardening
        # Harden as far as this process allows; on macOS a weak code signature is only logged.
        NONE = 0
        # Fail unless no other process of the same user can attach to or inject code into this
        # process. On macOS that needs a Hardened Runtime signature on the host executable, which a
        # stock ruby binary doesn't have. On Windows it also closes everything the process creates
        # afterwards to its own user. On Linux it adds nothing.
        REQUIRE_PROTECTED_SIGNATURE = 1

        # Applies the hardening, loading the native library if it isn't already. Raises
        # InvalidOperationError when it fails: treat that as a reason not to start.
        def self.apply(options = NONE, binding: nil)
          # Checked here so an unknown flag never reaches native code, which would refuse it anyway.
          unless options.is_a?(Integer) && options.nobits?(~REQUIRE_PROTECTED_SIGNATURE)
            raise ArgumentError, "Unknown process hardening option: #{options.inspect}."
          end

          require_signature = options.anybits?(REQUIRE_PROTECTED_SIGNATURE)
          flags = require_signature ? HkdfGuardNative::HARDEN_REQUIRE_PROTECTED_SIGNATURE : 0
          status = (binding || HkdfGuardNative.binding).harden_process(flags)
          return if status == NativeStatus::OK

          description = StatusDescriptions.describe(status)
          meaning = description ? " (#{description})" : ""
          raise InvalidOperationError, "Native process hardening failed with status #{status}#{meaning}."
        end
      end
    end
  end
end
