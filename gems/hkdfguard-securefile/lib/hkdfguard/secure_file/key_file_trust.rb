# frozen_string_literal: true

module HkdfGuard
  module SecureFile
    # Who, besides the operating system's administrators, TrustedFile trusts to have written a file it
    # reads. The file and every folder above it must be owned by a trusted principal, and no one else
    # may write, replace, rename or re-permission any of them: whoever can replace a secret file or
    # certificate chooses what the application reads.
    #
    # Always trusted: SYSTEM, Administrators and TrustedInstaller on Windows; root on Linux and macOS.
    # ADMINISTRATORS_ONLY trusts no one else, which is the default. Add the account or group your
    # deployment writes these files as - never the account the application runs as, unless it is a
    # developer machine: an application that can rewrite its own files can be made to roll back to an
    # older one.
    #
    # windows_principals: SID strings ("S-1-5-21-...-1005") that may also own, and hold write rights
    # on, a file and the folders above it. Groups that take in everyone or every account of a kind are
    # refused when a file is read (see WindowsChecks).
    # unix_user_ids: user ids that may also own a file, the directories above it, and the symbolic
    # links on its path.
    # unix_group_ids: group ids whose members may write a file or a directory above it: a
    # group-writable file or directory is refused unless its group is listed. Writable by others is
    # refused whatever is listed.
    KeyFileTrust = Data.define(:windows_principals, :unix_user_ids, :unix_group_ids) do
      def initialize(windows_principals: [], unix_user_ids: [], unix_group_ids: [])
        super(windows_principals: list(windows_principals, String, "windows_principals"),
              unix_user_ids: ids(unix_user_ids, "unix_user_ids"),
              unix_group_ids: ids(unix_group_ids, "unix_group_ids"))
      end

      private

      def list(values, type, name)
        values = Array(values)
        raise ArgumentError, "Every entry of #{name} must be a #{type}." unless values.all?(type)

        values.map { |value| value.dup.freeze }.freeze
      end

      def ids(values, name)
        values = Array(values)
        unless values.all? { |value| value.is_a?(Integer) && value.between?(0, 0xFFFF_FFFF) }
          raise ArgumentError, "Every entry of #{name} must be an Integer from 0 to 4294967295."
        end

        values.dup.freeze
      end
    end
    KeyFileTrust::ADMINISTRATORS_ONLY = KeyFileTrust.new
  end
end
