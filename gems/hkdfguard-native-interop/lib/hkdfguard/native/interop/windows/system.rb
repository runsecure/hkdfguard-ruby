# frozen_string_literal: true

require "openssl"

module HkdfGuard
  module Native
    module Interop
      module Windows
        # The Windows calls the loader makes, through Fiddle. kernel32 is a KnownDLL, already mapped
        # into every process; every other system library is opened by its absolute System32 path,
        # never searched for by name.
        # Thin bindings: the policy they feed is Windows::Loader's, tested on every platform with a fake.
        # These run only on Windows, so no other platform's coverage counts them.
        # :nocov:
        class System
          POINTER = Fiddle::SIZEOF_VOIDP
          P = Fiddle::TYPE_VOIDP
          I = Fiddle::TYPE_INT
          U = -Fiddle::TYPE_INT
          ABI = defined?(Fiddle::Function::STDCALL) ? Fiddle::Function::STDCALL : Fiddle::Function::DEFAULT

          INVALID_FILE_ATTRIBUTES = 0xFFFF_FFFF
          FILE_ATTRIBUTE_DIRECTORY = 0x10
          FILE_ATTRIBUTE_REPARSE_POINT = 0x400
          LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
          KF_FLAG_DONT_VERIFY = 0x4000
          # FOLDERID_ProgramFiles {905E63B6-C1BF-494E-B29C-65B732D3D21A}
          FOLDERID_PROGRAM_FILES = [0x905E63B6, 0xC1BF, 0x494E, 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A]
                                   .pack("VvvC8").freeze

          SE_FILE_OBJECT = 1
          OWNER_SECURITY_INFORMATION = 0x1
          DACL_SECURITY_INFORMATION = 0x4
          INHERIT_ONLY_ACE = 0x08
          # ACE types whose body is ACCESS_MASK then the SID: (callback) allow and (callback) deny.
          ALLOW_TYPES = [0x0, 0x9].freeze
          DENY_TYPES = [0x1, 0xA].freeze
          # Object deny entries have a different body, but only ever remove access.
          OBJECT_DENY_TYPES = [0x6, 0xC].freeze
          EVERYONE_SID = "S-1-1-0"
          GENERIC_ALL = 0x1000_0000

          # WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11D0-8CC2-00C04FC295EE}
          GENERIC_VERIFY_V2 = [0x00AAC56B, 0xCD44, 0x11D0, 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE]
                              .pack("VvvC8").freeze
          WTD_UI_NONE = 2
          WTD_REVOKE_NONE = 0
          WTD_REVOKE_WHOLECHAIN = 1
          WTD_CHOICE_FILE = 1
          WTD_STATEACTION_IGNORE = 0
          WTD_STATEACTION_VERIFY = 1
          WTD_STATEACTION_CLOSE = 2
          WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000
          WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT = 0x80
          TRUST_E_NO_SIGNER_CERT = -2_146_869_246 # 0x80096002
          NO_INTERACTIVE_USER = (1 << (POINTER * 8)) - 1 # INVALID_HANDLE_VALUE
          VS_FIXEDFILEINFO_SIGNATURE = 0xFEEF04BD
          MAX_MODULE_PATH = 32_768

          # Offsets of a C struct's fields, each a :dword or a :ptr, aligned as the compiler aligns
          # them for this process's pointer size; :size is the whole struct's.
          def self.layout(*fields)
            offset = 0
            offsets = fields.to_h do |name, kind|
              size = kind == :ptr ? POINTER : 4
              offset = (offset + size - 1) / size * size
              [name, offset].tap { offset += size }
            end
            offsets.merge(size: (offset + POINTER - 1) / POINTER * POINTER)
          end

          FILE_INFO = layout(%i[cb_struct dword], %i[file_path ptr], %i[file ptr], %i[known_subject ptr])
          TRUST_DATA = layout(%i[cb_struct dword], %i[policy_callback ptr], %i[sip_client ptr], %i[ui_choice dword],
                              %i[revocation_checks dword], %i[union_choice dword], %i[file ptr],
                              %i[state_action dword], %i[state_data ptr], %i[url_reference ptr],
                              %i[prov_flags dword], %i[ui_context dword], %i[signature_settings ptr])
          # CRYPT_PROVIDER_SGNR; pChainContext is its last member.
          PROVIDER_SIGNER = layout(%i[cb_struct dword], %i[verify_low dword], %i[verify_high dword],
                                   %i[cert_count dword], %i[certs ptr], %i[signer_type dword], %i[signer ptr],
                                   %i[error dword], %i[counter_count dword], %i[counters ptr], %i[chain ptr])
          # CERT_CHAIN_CONTEXT and CERT_SIMPLE_CHAIN, as far as the array each points to.
          CHAIN_CONTEXT = layout(%i[cb_size dword], %i[error_status dword], %i[info_status dword],
                                 %i[count dword], %i[items ptr])
          CERT_CHAIN_ELEMENT = layout(%i[cb_size dword], %i[cert_context ptr])
          CERT_CONTEXT = layout(%i[encoding dword], %i[encoded ptr], %i[encoded_size dword])

          # A module LoadLibraryEx mapped: what FiddleApi needs of a handle.
          class Module
            attr_reader :path, :address

            def initialize(system, address, path)
              @system = system
              @address = address
              @path = path
            end

            def sym(name)
              address = @system.call("kernel32", "GetProcAddress", [P, P], P, @address, name).to_i
              raise Fiddle::DLError, "unknown symbol \"#{name}\"" if address.zero?

              address
            end

            def close = @system.call("kernel32", "FreeLibrary", [P], I, @address)
          end

          def architecture = RbConfig::CONFIG["host_cpu"]

          # %ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll, Program Files from the known-folder setting.
          def installed_path
            out = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            guid = Fiddle::Pointer[FOLDERID_PROGRAM_FILES.dup]
            status = call("shell32", "SHGetKnownFolderPath", [P, U, P, P], I, guid, KF_FLAG_DONT_VERIFY, nil, out)
            address = read_ptr(out, 0)
            begin
              unless status.zero?
                raise SecurityCheckError,
                      "Could not find the Program Files folder (HRESULT #{status})."
              end

              "#{wide_string(address)}\\HkdfGuard\\v1\\#{Loader::FILE_NAME}"
            ensure
              call("ole32", "CoTaskMemFree", [P], Fiddle::TYPE_VOID, address) unless address.zero?
            end
          end

          def file?(path)
            attributes = attributes(path)
            attributes != INVALID_FILE_ATTRIBUTES && attributes.nobits?(FILE_ATTRIBUTE_DIRECTORY)
          end

          def reparse_point?(path)
            attributes = attributes(path)
            if attributes == INVALID_FILE_ATTRIBUTES
              raise IOError, "Could not read the attributes of '#{path}' (error #{last_error})."
            end

            attributes.anybits?(FILE_ATTRIBUTE_REPARSE_POINT)
          end

          # path's owner and DACL entries. A NULL DACL grants everyone everything, so it reads as such.
          # Raises IOError when they can't be read.
          def security(path)
            read_security(path) do |owner, dacl, descriptor|
              call("advapi32", "GetNamedSecurityInfoW", [P, U, U, P, P, P, P, P], U, wide(path), SE_FILE_OBJECT,
                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, owner, nil, dacl, nil, descriptor)
            end
          end

          # The owner and DACL entries of the file an open handle (an Integer HANDLE) refers to: what
          # was opened, whatever its path now names. path names it in the error.
          def handle_security(handle, path)
            read_security(path) do |owner, dacl, descriptor|
              call("advapi32", "GetSecurityInfo", [P, U, U, P, P, P, P, P], U, handle, SE_FILE_OBJECT,
                   OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, owner, nil, dacl, nil, descriptor)
            end
          end

          # "DOMAIN\name" (or "name") for a SID string, or nil when it maps to no account.
          def account_name(sid)
            out = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            return nil if call("advapi32", "ConvertStringSidToSidW", [P, P], I, wide(sid), out).zero?

            binary = read_ptr(out, 0)
            begin
              name = Fiddle::Pointer.malloc(512, Fiddle::RUBY_FREE)
              domain = Fiddle::Pointer.malloc(512, Fiddle::RUBY_FREE)
              name_size = Fiddle::Pointer[[256].pack("V")]
              domain_size = Fiddle::Pointer[[256].pack("V")]
              use = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
              found = call("advapi32", "LookupAccountSidW", [P, P, P, P, P, P, P], I, nil, binary, name, name_size,
                           domain, domain_size, use)
              return nil if found.zero?

              account = wide_string(name.to_i)
              owner_domain = wide_string(domain.to_i)
              owner_domain.empty? ? account : "#{owner_domain}\\#{account}"
            ensure
              call("kernel32", "LocalFree", [P], P, binary)
            end
          end

          # [status, VerifiedSigner]: WinVerifyTrust's result with the generic Authenticode policy, no
          # revocation check and no network fetch, and - when it is 0 - the signer read from the chain
          # it validated, before its state is released.
          def verify_embedded_signature(path)
            with_trust_data(path, WTD_REVOKE_NONE, WTD_STATEACTION_VERIFY,
                            WTD_CACHE_ONLY_URL_RETRIEVAL) do |data, verify|
              status = verify.call
              begin
                signer = status.zero? ? signer_from(read_ptr(data, TRUST_DATA[:state_data])) : nil
                status = TRUST_E_NO_SIGNER_CERT if status.zero? && signer.nil?
                [status, signer]
              ensure
                write_dword(data, TRUST_DATA[:state_action], WTD_STATEACTION_CLOSE)
                verify.call
              end
            end
          end

          # WinVerifyTrust again, checking every certificate below the root for revocation, network
          # allowed. No state is kept.
          def check_revocation(path)
            with_trust_data(path, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_IGNORE,
                            WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT) { |_, verify| verify.call }
          end

          def read_head(path, limit) = File.binread(path, limit) || "".b

          # "major.minor.patch" from the version resource, or nil when there is none.
          def file_version(path)
            name = wide(path)
            size = call("version", "GetFileVersionInfoSizeW", [P, P], U, name, nil)
            return nil if size.zero?

            block = Fiddle::Pointer.malloc(size, Fiddle::RUBY_FREE)
            return nil if call("version", "GetFileVersionInfoW", [P, U, U, P], I, name, 0, size, block).zero?

            info = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            length = Fiddle::Pointer.malloc(4, Fiddle::RUBY_FREE)
            return nil if call("version", "VerQueryValueW", [P, P, P, P], I, block, wide("\\"), info, length).zero?

            address = read_ptr(info, 0)
            return nil if address.zero? || length[0, 4].unpack1("V") < 52

            signature, _, most, least = Fiddle::Pointer.new(address)[0, 16].unpack("V4")
            return nil unless signature == VS_FIXEDFILEINFO_SIGNATURE

            "#{most >> 16}.#{most & 0xFFFF}.#{least >> 16}"
          end

          # Maps path with its own imports resolved from System32 only.
          def load_library(path)
            address = call("kernel32", "LoadLibraryExW", [P, P, U], P, wide(path), nil,
                           LOAD_LIBRARY_SEARCH_SYSTEM32).to_i
            if address.zero?
              raise NativeLibraryNotFoundError,
                    "Windows could not load '#{path}', or one of the System32 libraries it imports (error " \
                    "#{last_error})."
            end
            Module.new(self, address, path)
          end

          def module_file_name(handle)
            buffer = Fiddle::Pointer.malloc(MAX_MODULE_PATH * 2, Fiddle::RUBY_FREE)
            length = call("kernel32", "GetModuleFileNameW", [P, P, U], U, handle.address, buffer, MAX_MODULE_PATH)
            if length.zero? || length >= MAX_MODULE_PATH
              raise SecurityCheckError,
                    "Could not read which file Windows loaded for '#{handle.path}' (error #{last_error}); refusing " \
                    "to use it."
            end
            utf8(buffer[0, length * 2])
          end

          def close_library(handle) = handle.close

          # This process's working set as [minimum, maximum, flags] (GetProcessWorkingSetSizeEx), or nil
          # when Windows won't say; last_error says why. For SessionMemory.
          def working_set
            slots = Array.new(3) { Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE) }
            return nil if call("kernel32", "GetProcessWorkingSetSizeEx", [P, P, P, P], I, current_process,
                               *slots).zero?

            [read_ptr(slots[0], 0), read_ptr(slots[1], 0), read_dword(slots[2], 0)]
          end

          # Sets this process's working set (SetProcessWorkingSetSizeEx); false when Windows refuses,
          # last_error says why. For SessionMemory.
          def set_working_set(minimum, maximum, flags)
            !call("kernel32", "SetProcessWorkingSetSizeEx", [P, Fiddle::TYPE_SIZE_T, Fiddle::TYPE_SIZE_T, U], I,
                  current_process, minimum, maximum, flags).zero?
          end

          # The thread's last Windows error, as of the latest call through Fiddle.
          def last_error = Fiddle.respond_to?(:win32_last_error) ? Fiddle.win32_last_error : "unknown"

          def call(library, name, arguments, result, *values)
            @functions ||= {}
            function = @functions[name] ||= Fiddle::Function.new(dll(library)[name], arguments, result, ABI,
                                                                 name: name)
            function.call(*values)
          end

          private

          # Yields slots for the owner, DACL and security descriptor to a Get*SecurityInfo call, and
          # reads what it put there.
          def read_security(path)
            owner = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            dacl = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            descriptor = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            error = yield owner, dacl, descriptor
            unless error.zero?
              raise IOError,
                    "Could not read the owner and access control of '#{path}' (error #{error})."
            end

            begin
              owner_address = read_ptr(owner, 0)
              Security.new(owner: owner_address.zero? ? nil : sid_string(owner_address), aces: aces(read_ptr(dacl, 0)))
            ensure
              call("kernel32", "LocalFree", [P], P, read_ptr(descriptor, 0))
            end
          end

          def with_trust_data(path, revocation, action, flags)
            file_path = wide(path)
            file = Fiddle::Pointer.malloc(FILE_INFO[:size], Fiddle::RUBY_FREE)
            file[0, FILE_INFO[:size]] = "\0".b * FILE_INFO[:size]
            write_dword(file, FILE_INFO[:cb_struct], FILE_INFO[:size])
            write_ptr(file, FILE_INFO[:file_path], file_path.to_i)
            data = Fiddle::Pointer.malloc(TRUST_DATA[:size], Fiddle::RUBY_FREE)
            data[0, TRUST_DATA[:size]] = "\0".b * TRUST_DATA[:size]
            { cb_struct: TRUST_DATA[:size], ui_choice: WTD_UI_NONE, revocation_checks: revocation,
              union_choice: WTD_CHOICE_FILE, state_action: action, prov_flags: flags }
              .each { |field, value| write_dword(data, TRUST_DATA[field], value) }
            write_ptr(data, TRUST_DATA[:file], file.to_i)
            action_guid = Fiddle::Pointer[GENERIC_VERIFY_V2.dup]
            verify = -> { call("wintrust", "WinVerifyTrust", [P, P, P], I, NO_INTERACTIVE_USER, action_guid, data) }
            yield data, verify
          end

          # The primary signer's chain, leaf first, from the verify call's state; nil if any link is missing.
          def signer_from(state)
            provider = call("wintrust", "WTHelperProvDataFromStateData", [P], P, state).to_i
            return nil if provider.zero?

            signer = call("wintrust", "WTHelperGetProvSignerFromChain", [P, U, I, U], P, provider, 0, 0, 0).to_i
            return nil if signer.zero?

            signer = Fiddle::Pointer.new(signer)
            return nil if read_dword(signer, 0) < PROVIDER_SIGNER[:size]

            chain = read_ptr(signer, PROVIDER_SIGNER[:chain])
            return nil if chain.zero?

            certificates = chain_certificates(chain)
            return nil if certificates.empty?

            leaf = certificates.first
            VerifiedSigner.new(leaf_subject: Loader.dotnet_subject(leaf.subject.to_a),
                               leaf_eku_oids: eku_oids(leaf),
                               root_sha256: OpenSSL::Digest::SHA256.hexdigest(certificates.last.to_der).upcase)
          end

          # The certificates of the chain context's first simple chain, leaf first.
          def chain_certificates(address)
            context = Fiddle::Pointer.new(address)
            return [] if read_dword(context, CHAIN_CONTEXT[:count]).zero?

            simple = Fiddle::Pointer.new(Fiddle::Pointer.new(read_ptr(context, CHAIN_CONTEXT[:items]))[0, POINTER]
                                                                                  .unpack1("J"))
            count = read_dword(simple, CHAIN_CONTEXT[:count])
            elements = Fiddle::Pointer.new(read_ptr(simple, CHAIN_CONTEXT[:items]))
            Array.new(count) do |index|
              element = Fiddle::Pointer.new(elements[index * POINTER, POINTER].unpack1("J"))
              cert = Fiddle::Pointer.new(read_ptr(element, CERT_CHAIN_ELEMENT[:cert_context]))
              encoded = Fiddle::Pointer.new(read_ptr(cert, CERT_CONTEXT[:encoded]))
              OpenSSL::X509::Certificate.new(encoded[0, read_dword(cert, CERT_CONTEXT[:encoded_size])])
            end
          end

          def eku_oids(certificate)
            certificate.extensions.select { |e| e.oid == "extendedKeyUsage" }.flat_map do |extension|
              OpenSSL::ASN1.decode(extension.value_der).value.map(&:oid)
            end
          end

          def aces(dacl)
            return [Ace.new(type: :allow, inherit_only: false, sid: EVERYONE_SID, mask: GENERIC_ALL)] if dacl.zero?

            count = Fiddle::Pointer.new(dacl)[4, 2].unpack1("v")
            entry = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            Array.new(count) do |index|
              if call("advapi32", "GetAce", [P, U, P], I, dacl, index, entry).zero?
                raise SecurityCheckError, "Could not read access control entry #{index} (error #{last_error})."
              end

              ace(Fiddle::Pointer.new(read_ptr(entry, 0)))
            end
          end

          def ace(pointer)
            type, flags = pointer[0, 2].unpack("CC")
            inherit_only = flags.anybits?(INHERIT_ONLY_ACE)
            kind = if ALLOW_TYPES.include?(type) then :allow
                   elsif DENY_TYPES.include?(type) || OBJECT_DENY_TYPES.include?(type) then :deny
                   else :unknown
                   end
            unless ALLOW_TYPES.include?(type) || DENY_TYPES.include?(type)
              return Ace.new(type: kind, inherit_only: inherit_only, sid: nil, mask: 0)
            end

            Ace.new(type: kind, inherit_only: inherit_only, sid: sid_string(pointer.to_i + 8),
                    mask: pointer[4, 4].unpack1("V"))
          end

          def sid_string(address)
            out = Fiddle::Pointer.malloc(POINTER, Fiddle::RUBY_FREE)
            if call("advapi32", "ConvertSidToStringSidW", [P, P], I, address, out).zero?
              raise SecurityCheckError, "Could not read a security identifier (error #{last_error})."
            end

            string = read_ptr(out, 0)
            begin
              wide_string(string)
            ensure
              call("kernel32", "LocalFree", [P], P, string)
            end
          end

          def attributes(path) = call("kernel32", "GetFileAttributesW", [P], U, wide(path))

          def dll(name)
            @dlls ||= {}
            @dlls[name] ||= Fiddle::Handle.new(name == "kernel32" ? "kernel32.dll" : "#{system_directory}\\#{name}.dll")
          end

          def system_directory
            @system_directory ||= begin
              buffer = Fiddle::Pointer.malloc(520, Fiddle::RUBY_FREE)
              length = call("kernel32", "GetSystemDirectoryW", [P, U], U, buffer, 260)
              if length.zero? || length >= 260
                raise SecurityCheckError, "Could not find the System32 folder (error #{last_error})."
              end

              utf8(buffer[0, length * 2])
            end
          end

          def wide(string) = Fiddle::Pointer["#{string}\0".encode(Encoding::UTF_16LE).b]

          def wide_string(address)
            length = call("kernel32", "lstrlenW", [P], I, address)
            utf8(Fiddle::Pointer.new(address)[0, length * 2])
          end

          def utf8(bytes) = bytes.force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8)
          def read_ptr(pointer, offset) = pointer[offset, POINTER].unpack1("J")
          def read_dword(pointer, offset) = pointer[offset, 4].unpack1("V")
          def write_ptr(pointer, offset, value) = pointer[offset, POINTER] = [value].pack("J")
          def write_dword(pointer, offset, value) = pointer[offset, 4] = [value].pack("V")
          # GetCurrentProcess's pseudo-handle, which needs no closing.
          def current_process = call("kernel32", "GetCurrentProcess", [], P)
        end
        # :nocov:
      end
    end
  end
end
