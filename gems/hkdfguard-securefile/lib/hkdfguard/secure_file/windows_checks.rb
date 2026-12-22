# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # Decides whether a file on Windows can be trusted, by the native library's (hkdfguard_open_file's)
    # rules:
    # - The path names a file on a local fixed drive. UNC paths, device paths (\\?\, \\.\) and network
    #   drives are refused before anything is opened, so no server named in a path is ever contacted.
    # - The opened file's final path - with every symbolic link, junction, mount point and substituted
    #   drive resolved - is the path that was asked for, once it has been made full (GetFullPathNameW
    #   expands no 8.3 short name: a path spelled with one doesn't match the final path and is
    #   refused). So nothing on the path redirects it, and the folders checked are the ones the file
    #   is in.
    # - The file, and every folder above it, is owned by a trusted principal, and grants no one else
    #   any right to write, append, delete, rename, change its permissions or take ownership. For a
    #   folder that also covers creating files and folders in it. The drive root is held only to what
    #   could rename or delete what's beneath it, since a default C:\ lets Authenticated Users create
    #   folders.
    # Trusted principals are SYSTEM, Administrators, TrustedInstaller and
    # KeyFileTrust#windows_principals.
    class WindowsChecks
      Loader = Native::Interop::Windows::Loader
      ALWAYS_TRUSTED = Loader::TRUSTED_SIDS
      # Groups every account, every signed-in one, or every one of a broad kind is in: trusting one
      # trusts far more than a deployer.
      NEVER_TRUSTED = [
        "S-1-1-0",     # Everyone
        "S-1-5-11",    # Authenticated Users
        "S-1-5-32-545", # BUILTIN\Users
        "S-1-5-32-546", # BUILTIN\Guests
        "S-1-5-4",     # every interactive logon
        "S-1-5-14",    # every remote desktop logon
        "S-1-5-2",     # every network logon
        "S-1-5-3",     # every batch logon
        "S-1-5-6",     # every service process
        "S-1-5-15",    # everyone in the organization
        "S-1-5-7",     # Anonymous
        "S-1-5-113"    # Local account: every local account
      ].freeze
      # Domain Users, Domain Guests and Domain Computers, by their relative ids in any domain.
      NEVER_TRUSTED_DOMAIN_RIDS = [513, 514, 515].freeze
      GUARDED_RIGHTS = Loader::GUARDED_RIGHTS
      GUARDED_ROOT_RIGHTS = Loader::GUARDED_ROOT_RIGHTS
      SID_FORM = /\AS-1-\d+(?:-\d+){0,15}\z/i

      # account_name: the account a SID string names ("DOMAIN\name"), or nil (Windows::System's).
      def initialize(account_name)
        @account_name = account_name
      end

      # Whether sid (a canonical SID string) is one of NEVER_TRUSTED, or a domain's Domain Users,
      # Domain Guests or Domain Computers.
      def self.never_trusted?(sid)
        return true if NEVER_TRUSTED.include?(sid)

        parts = sid.split("-")
        # An account domain's SIDs are S-1-5-21-a-b-c, its accounts' S-1-5-21-a-b-c-rid.
        return false unless parts[1..3] == %w[1 5 21] && parts.size > 7

        NEVER_TRUSTED_DOMAIN_RIDS.include?(parts.last.to_i)
      end

      # The SIDs trust trusts, the always-trusted ones included. Raises ArgumentError when a listed
      # value isn't a SID, or is one every account is in.
      def trusted_principals(trust)
        ALWAYS_TRUSTED + trust.windows_principals.map do |value|
          unless SID_FORM.match?(value)
            raise ArgumentError,
                  "KeyFileTrust#windows_principals holds '#{value}', which is not a security identifier (S-1-...)."
          end

          sid = value.sub(/\As/, "S").gsub(/-0+(?=\d)/, "-")
          if self.class.never_trusted?(sid)
            raise ArgumentError,
                  "KeyFileTrust#windows_principals holds #{describe(sid)}, a group every account, every signed-in " \
                  "one, or every one of a broad kind is in; trusting it would trust far more than a deployer to " \
                  "replace a trusted file. Use a group of the deployers alone."
          end
          sid
        end
      end

      # Refuses a path that isn't on a local fixed drive, before anything is opened. drive_type is
      # .NET's DriveType name for the drive the path's root names ("Fixed", "Network", "Removable"...).
      def verify_path_form(full_path, drive_type)
        if full_path.start_with?("\\\\", "//")
          raise untrusted(full_path, "it is a UNC or device path; trusted files are only read from a local drive")
        end
        return if drive_type == "Fixed"

        raise untrusted(full_path,
                        "it is on a #{drive_type} drive; trusted files are only read from a local fixed drive")
      end

      # Requires the opened file's final path (GetFinalPathNameByHandleW's \\?\C:\...) to be the one
      # that was asked for.
      def verify_final_path(full_path, final_path)
        local = final_path.start_with?("\\\\?\\") && !final_path.downcase.start_with?("\\\\?\\unc\\")
        return if local && final_path[4..].casecmp?(full_path)

        raise untrusted(full_path, "it opens '#{final_path}' - its path runs through a symbolic link, junction, " \
                                   "mount point or substituted drive. Configure it as the full, real path")
      end

      # Refuses a folder that is a symbolic link, junction or other reparse point.
      def verify_not_reparse_point(reparse_point, full_path, folder)
        return unless reparse_point

        raise untrusted(full_path, "'#{folder}' is a symbolic link, junction or other reparse point")
      end

      # A trusted owner, and no Allow entry granting any of guarded_rights to anyone else. Inherit-only
      # entries don't apply to the item itself, and Deny entries can only remove access, so both are
      # ignored. An entry the system layer couldn't read is refused.
      def verify_trusted_only(security, full_path, item, guarded_rights, trusted)
        unless trusted.include?(security.owner)
          raise untrusted(full_path, "'#{item}' is owned by #{describe(security.owner)}, not SYSTEM, Administrators, " \
                                     "TrustedInstaller or a trusted deployer")
        end

        security.aces.each do |ace|
          next if ace.type == :deny || ace.inherit_only
          if ace.type == :unknown
            raise untrusted(full_path,
                            "'#{item}' has an access control entry this check can't read")
          end
          next if ace.mask.nobits?(guarded_rights) || trusted.include?(ace.sid)

          raise untrusted(full_path, "'#{item}' grants #{Loader.describe_rights(ace.mask)} to #{describe(ace.sid)}")
        end
      end

      private

      def untrusted(path, why)
        UnauthorizedAccessError.new("'#{path}' is not trusted: #{why}. Keep it in a folder of its own that only " \
                                    "administrators (or a trusted deployer, see KeyFileTrust) can modify, with " \
                                    "inherited permissions removed.")
      end

      def describe(sid)
        return "an unknown principal" if sid.nil?

        name = @account_name.call(sid)
        name ? "#{name} (#{sid})" : sid
      end
    end
  end
end
