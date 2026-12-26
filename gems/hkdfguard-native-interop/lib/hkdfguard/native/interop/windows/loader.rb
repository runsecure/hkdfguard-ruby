# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      # Windows: the library is loaded from its one installed location and nowhere else.
      module Windows
        # Which results of the revocation-enforcing WinVerifyTrust call refuse the library: only a
        # definite revocation, or a certificate in the machine's Untrusted Certificates store. Unreachable
        # revocation servers let the load continue.
        module RevocationPolicy
          CERTIFICATE_REVOKED = -2_146_762_484 # 0x800B010C CERT_E_REVOKED
          CRYPT_REVOKED = -2_146_885_616       # 0x80092010 CRYPT_E_REVOKED
          EXPLICIT_DISTRUST = -2_146_762_479   # 0x800B0111 TRUST_E_EXPLICIT_DISTRUST

          module_function

          def refuses?(status) = [CERTIFICATE_REVOKED, CRYPT_REVOKED, EXPLICIT_DISTRUST].include?(status)

          def verify(path, status)
            return unless refuses?(status)

            if status == EXPLICIT_DISTRUST
              raise SecurityCheckError,
                    "'#{path}' is signed with a certificate this machine explicitly distrusts (it is in an Untrusted " \
                    "Certificates store); refusing to load it."
            end

            raise SecurityCheckError,
                  "'#{path}' is signed with a certificate that has been revoked; refusing to load it. Install a " \
                  "current release."
          end
        end

        # An access control entry as the location check needs it: allow or deny (or :unknown, for an
        # entry type the system layer can't read, which is refused), whether it is inherit-only, the
        # principal's SID string and the access mask.
        Ace = Data.define(:type, :inherit_only, :sid, :mask)
        # A path's owner SID string (nil when it has none) and its DACL's entries.
        Security = Data.define(:owner, :aces)
        # What WinVerifyTrust accepted: the leaf's subject (as .NET formats it), its EKU OIDs, and the
        # SHA-256 (hex) of the root the validated chain ends at.
        VerifiedSigner = Data.define(:leaf_subject, :leaf_eku_oids, :root_sha256)

        # Verifies and loads HkdfGuard.dll. Every check passes before the file is mapped:
        # 1. It exists at %ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll, Program Files coming from the
        #    known-folder setting, which only an administrator can change - not the environment.
        # 2. No component of that path below the drive root is a reparse point.
        # 3. Every one of those components is owned by, and writable only by, SYSTEM, Administrators or
        #    TrustedInstaller; the drive root is held only to what could rename the folder beneath it.
        # 4. A valid Authenticode signature issued to EXPECTED_PUBLISHER, for code signing under
        #    HkdfGuard's Artifact Signing profile, whose validated chain ends at the pinned root.
        # 5. Its (signed) PE header marks it a DLL for this process's architecture.
        # 6. Its (signed) version resource is at least 0.9.4.
        # 7. No certificate in the chain revoked or explicitly distrusted: checked last, network allowed,
        #    refused only on a definite answer.
        # Its imports are then resolved from System32 only, and the module Windows mapped must be the
        # verified file. Any failed check raises; there is no fallback and no override.
        class Loader
          FILE_NAME = "HkdfGuard.dll"
          EXPECTED_PUBLISHER = "CN=Torin Blair, O=Torin Blair, L=Littleton, S=co, C=US"
          # Microsoft Identity Verification Root Certificate Authority 2020, the root of Azure Artifact
          # Signing. Compared by hash, never by name.
          EXPECTED_ROOT_SHA256 = "5367F20C7ADE0E2BCA790915056D086B720C33C1FA2A2661ACF787E3292E1270"
          # HkdfGuard's Artifact Signing certificate profile.
          EXPECTED_PROFILE_EKU = "1.3.6.1.4.1.311.97.492781510.305179978.413069662.611988563"
          CODE_SIGNING_EKU = "1.3.6.1.5.5.7.3.3"
          MINIMUM_LIBRARY_VERSION = "0.9.4"

          SYSTEM_SID = "S-1-5-18"
          ADMINISTRATORS_SID = "S-1-5-32-544"
          # NT SERVICE\TrustedInstaller's fixed service SID.
          TRUSTED_INSTALLER_SID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
          TRUSTED_SIDS = [SYSTEM_SID, ADMINISTRATORS_SID, TRUSTED_INSTALLER_SID].freeze

          # FileSystemRights, by .NET's names.
          RIGHTS = {
            "ReadData" => 0x1, "WriteData" => 0x2, "AppendData" => 0x4, "ReadExtendedAttributes" => 0x8,
            "WriteExtendedAttributes" => 0x10, "ExecuteFile" => 0x20, "DeleteSubdirectoriesAndFiles" => 0x40,
            "ReadAttributes" => 0x80, "WriteAttributes" => 0x100, "Delete" => 0x10000, "ReadPermissions" => 0x20000,
            "ChangePermissions" => 0x40000, "TakeOwnership" => 0x80000, "Synchronize" => 0x100000,
            "GenericAll" => 0x10000000, "GenericExecute" => 0x20000000, "GenericWrite" => 0x40000000,
            "GenericRead" => 0x80000000
          }.freeze
          # Any right that lets a principal change what this path loads.
          GUARDED_RIGHTS = %w[WriteData AppendData WriteExtendedAttributes DeleteSubdirectoriesAndFiles Delete
                              ChangePermissions TakeOwnership GenericAll GenericWrite].sum { RIGHTS.fetch(_1) }
          # On the drive root, only what lets a principal rename or delete an entry directly beneath it.
          GUARDED_ROOT_RIGHTS = %w[DeleteSubdirectoriesAndFiles ChangePermissions TakeOwnership GenericAll]
                                .sum { RIGHTS.fetch(_1) }

          IMAGE_FILE_DLL = 0x2000
          MACHINES = { 0x8664 => "Amd64", 0xAA64 => "Arm64", 0x14C => "I386" }.freeze
          ARCHITECTURES = { "x64" => [0x8664, "X64"], "x86_64" => [0x8664, "X64"], "amd64" => [0x8664, "X64"],
                            "arm64" => [0xAA64, "Arm64"], "aarch64" => [0xAA64, "Arm64"],
                            "i386" => [0x14C, "X86"], "i686" => [0x14C, "X86"], "x86" => [0x14C, "X86"] }.freeze
          PE_HEAD_LIMIT = 4096

          # system: the OS calls (Windows::System, or a fake).
          def initialize(system)
            @system = system
          end

          # Verifies and loads the library: a LoadedLibrary.
          def load
            path = @system.installed_path
            unless @system.file?(path)
              raise NativeLibraryNotFoundError,
                    "The HkdfGuard native KMS library is not installed at '#{path}'. Install it there; it is never " \
                    "loaded from anywhere else."
            end

            verify_location(path)
            verify_signature(path, EXPECTED_PUBLISHER)
            verify_image_kind(path, @system.read_head(path, PE_HEAD_LIMIT), @system.architecture)
            version = @system.file_version(path)
            verify_minimum_version(path, version)
            RevocationPolicy.verify(path, @system.check_revocation(path))
            handle = @system.load_library(path)
            begin
              verify_loaded_module(path, @system.module_file_name(handle))
            rescue StandardError
              @system.close_library(handle)
              raise
            end
            LoadedLibrary.new(handle: handle, path: path, version: version)
          end

          # The file and each folder below the drive root: not a reparse point, owned and writable only
          # by trusted principals. The drive root must be owned by a trusted principal and let no one
          # else rename or delete what's directly beneath it.
          def verify_location(path)
            item = self.class.strip_long_path_prefix(path)
            loop do
              parent = self.class.parent_of(item)
              if parent.nil?
                verify_trusted_only(@system.security(item), item, GUARDED_ROOT_RIGHTS)
                break
              end
              if @system.reparse_point?(item)
                raise SecurityCheckError,
                      "'#{item}' is a symbolic link or junction; the HkdfGuard native library is only loaded " \
                      "through a real path."
              end
              verify_trusted_only(@system.security(item), item, GUARDED_RIGHTS)
              item = parent
            end
          end

          # A trusted owner, and no Allow entry granting a guarded right to anyone else. Inherit-only
          # entries don't apply to this item, and Deny entries can only remove access.
          def verify_trusted_only(security, path, guarded_rights)
            unless TRUSTED_SIDS.include?(security.owner)
              raise SecurityCheckError,
                    "'#{path}' is owned by #{describe(security.owner)}; the HkdfGuard native library is only loaded " \
                    "from a location owned by SYSTEM, Administrators, or TrustedInstaller."
            end
            security.aces.each do |ace|
              next if ace.type == :deny || ace.inherit_only
              if ace.type == :unknown
                raise SecurityCheckError,
                      "'#{path}' has an access control entry this loader can't read; the HkdfGuard native library is " \
                      "only loaded from a location whose access it can check."
              end
              next if ace.mask.nobits?(guarded_rights) || TRUSTED_SIDS.include?(ace.sid)

              raise SecurityCheckError,
                    "'#{path}' grants #{self.class.describe_rights(ace.mask)} to #{describe(ace.sid)}; the HkdfGuard " \
                    "native library is only loaded from a location that only SYSTEM, Administrators, or " \
                    "TrustedInstaller can modify."
            end
          end

          # A valid, trusted Authenticode signature whose signer - read from the chain WinVerifyTrust
          # itself validated, not a second chain that might differ from it - passes
          # verify_signer_identity.
          def verify_signature(path, expected_publisher)
            status, signer = @system.verify_embedded_signature(path)
            unless status.zero?
              raise SecurityCheckError,
                    "'#{path}' does not carry a valid, trusted Authenticode signature (WinVerifyTrust status " \
                    "0x#{format('%08X', status & 0xFFFF_FFFF)})."
            end
            verify_signer_identity(path, signer, expected_publisher)
          end

          # The leaf is issued to expected_publisher, carries the Code Signing EKU and the profile EKU,
          # and its chain ends at the pinned root. The chain's trust is WinVerifyTrust's to decide.
          def verify_signer_identity(path, signer, expected_publisher)
            unless signer.leaf_subject == expected_publisher
              raise SecurityCheckError,
                    "'#{path}' is signed by '#{signer.leaf_subject}', not the expected HkdfGuard publisher " \
                    "'#{expected_publisher}'."
            end
            unless signer.root_sha256.casecmp?(EXPECTED_ROOT_SHA256)
              raise SecurityCheckError,
                    "'#{path}' is signed under a root with SHA-256 #{signer.root_sha256}, not Microsoft Identity " \
                    "Verification Root Certificate Authority 2020 (#{EXPECTED_ROOT_SHA256}), which HkdfGuard is " \
                    "signed under."
            end
            unless signer.leaf_eku_oids.include?(CODE_SIGNING_EKU)
              raise SecurityCheckError,
                    "'#{path}' is signed with a certificate not issued for code signing (no EKU #{CODE_SIGNING_EKU})."
            end
            return if signer.leaf_eku_oids.include?(EXPECTED_PROFILE_EKU)

            raise SecurityCheckError,
                  "'#{path}' is signed with a certificate not issued under HkdfGuard's Artifact Signing profile (no " \
                  "EKU #{EXPECTED_PROFILE_EKU})."
          end

          # The (signed) PE header must mark the file a DLL for this process's architecture.
          def verify_image_kind(path, head, architecture)
            characteristics, machine = self.class.read_pe_header(head)
            raise SecurityCheckError, "Could not read the PE header of '#{path}'; refusing to load it." if machine.nil?

            unless characteristics.anybits?(IMAGE_FILE_DLL)
              raise SecurityCheckError,
                    "'#{path}' is signed by the HkdfGuard publisher but is not a DLL (an executable renamed into " \
                    "place?); refusing to load it."
            end
            expected, name = ARCHITECTURES.fetch(architecture.to_s.downcase, [nil, architecture])
            return if machine == expected

            raise SecurityCheckError,
                  "'#{path}' is built for #{MACHINES.fetch(machine) { format('0x%04X', machine) }}, but this is a " \
                  "#{name} process; refusing to load it."
          end

          # The signed version resource ("major.minor.patch", or nil when there is none) must be at least
          # MINIMUM_LIBRARY_VERSION.
          def verify_minimum_version(path, version)
            if version.nil?
              raise SecurityCheckError,
                    "'#{path}' carries no readable version resource, so it predates #{MINIMUM_LIBRARY_VERSION}, the " \
                    "oldest HkdfGuard native library this package accepts; install a current release."
            end
            return if Gem::Version.new(version) >= Gem::Version.new(MINIMUM_LIBRARY_VERSION)

            raise SecurityCheckError,
                  "'#{path}' is HkdfGuard native library version #{version}, older than the minimum this package " \
                  "accepts (#{MINIMUM_LIBRARY_VERSION}); install a current release."
          end

          # The module Windows mapped must be the verified file: LoadLibraryEx returns an already-loaded
          # module of the same name, and honours redirection, without mapping the path it was given.
          # Compared ignoring case, as NTFS names are, and any \\?\ prefix.
          def verify_loaded_module(verified, loaded)
            return if self.class.strip_long_path_prefix(loaded).casecmp?(self.class.strip_long_path_prefix(verified))

            raise SecurityCheckError,
                  "'#{verified}' passed verification, but Windows loaded '#{loaded}' instead (a module of the same " \
                  "name was already loaded, or the load was redirected); refusing to use it."
          end

          # [characteristics, machine] from a PE file's first bytes, or nil when they aren't a PE header.
          def self.read_pe_header(head)
            return nil if head.nil? || head.bytesize < 0x40 || !head.start_with?("MZ")

            at = head.unpack1("V", offset: 0x3C)
            return nil if at + 24 > head.bytesize || head.byteslice(at, 4) != "PE\0\0".b

            machine = head.unpack1("v", offset: at + 4)
            characteristics = head.unpack1("v", offset: at + 22)
            [characteristics, machine]
          end

          def self.strip_long_path_prefix(path)
            if path.downcase.start_with?("\\\\?\\unc\\") then "\\\\#{path[8..]}"
            elsif path.start_with?("\\\\?\\") then path[4..]
            else path
            end
          end

          # The folder above a Windows path, or nil for a drive root ("C:\").
          def self.parent_of(path)
            trimmed = path.sub(%r{[\\/]+\z}, "")
            return nil if trimmed.match?(/\A[A-Za-z]:\z/) || trimmed.empty?

            slash = trimmed.rindex(%r{[\\/]})
            return nil if slash.nil?

            parent = trimmed[0, slash]
            parent.match?(/\A[A-Za-z]:\z/) ? "#{parent}\\" : parent
          end

          # A mask by .NET's FileSystemRights names, with any bits they don't name in hex.
          def self.describe_rights(mask)
            names = RIGHTS.select { |_, bit| mask.allbits?(bit) }.keys
            rest = mask & ~RIGHTS.values.sum
            names << format("0x%X", rest) if rest.positive?
            names.empty? ? "0" : names.join(", ")
          end

          # A certificate subject as .NET formats it: most specific component first, ", "-separated,
          # ST written S. entries are [type, value] pairs as OpenSSL::X509::Name#to_a gives them,
          # least specific first.
          def self.dotnet_subject(entries)
            short = { "ST" => "S", "emailAddress" => "E", "street" => "STREET", "serialNumber" => "SERIALNUMBER" }
            entries.reverse.map { |type, value| "#{short.fetch(type, type)}=#{value}" }.join(", ")
          end

          private

          def describe(sid)
            return "an unknown principal" if sid.nil?

            name = @system.account_name(sid)
            name ? "#{name} (#{sid})" : sid
          end
        end
      end
    end
  end
end
