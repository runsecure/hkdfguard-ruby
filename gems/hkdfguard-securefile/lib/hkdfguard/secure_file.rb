# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/native/interop"

module HkdfGuard
  # Reads files only from where the operating system's administrators, and the principals a
  # KeyFileTrust adds, could have put them (.NET HkdfGuard.SecureFile).
  module SecureFile
  end
end

require_relative "secure_file/key_file_trust"
require_relative "secure_file/unix_checks"
require_relative "secure_file/posix_acl"
require_relative "secure_file/unix_filesystem"
require_relative "secure_file/windows_checks"
require_relative "secure_file/unix_system"
require_relative "secure_file/windows_system"
require_relative "secure_file/trusted_file"
