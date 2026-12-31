# frozen_string_literal: true

require_relative "../../../test/support/helper"
require "hkdfguard/secure_file"
require_relative "../../../test/support/trusted_folder"

module SecureFileTest
  SF = HkdfGuard::SecureFile
  I = HkdfGuard::Native::Interop
  W = I::Windows

  def self.status(owner, group, mode, type = :directory, grants = nil)
    I::FileStatus.new(owner_id: owner, group_id: group, permissions: mode, type: type, acl_write_grants: grants)
  end

  # A filesystem of paths to FileStatus, plus symbolic links' targets.
  class FakeFs
    attr_reader :statuses, :links

    def initialize(statuses = {}, links = {})
      @statuses = statuses
      @links = links
    end

    def status(path) = @statuses[path]
    def read_link(path) = @links[path]
  end

  RealFiles = HkdfGuardTest::TrustedFolder
end
