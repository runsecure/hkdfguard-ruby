# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      module Linux
        # The Linux library's version floor. From 0.9.5 on, libhkdfguard.so.1 states its version in an ELF
        # note, read from the file itself before it is loaded (Elf.read_version_note). So the version is
        # the loaded file's own, however it was installed: by a package, from the container overlay image,
        # or from the standalone tarball. It is the file's word about itself, not proof; the path checks
        # are what stop anyone but root from replacing the file.
        #
        # An older library has no note, and its version is the package manager's record: dpkg's status
        # file, which is root's, like the library; or, where dpkg has no record of it, rpm, asked which
        # installed package owns the file. A library with neither a note nor an installed record has no
        # version that can be established, and is refused. So is one without a note whose package is
        # recorded at 0.9.5 or later: that release's file has one, so this file is not the package's.
        module PackageVersion
          # The Debian package that installs the library.
          PACKAGE = "libhkdfguard1"
          # The RPM packages that do: Fedora-family distributions', and SUSE's.
          RPM_PACKAGES = ["hkdfguard-libs", PACKAGE].freeze
          # dpkg's record of every package and its installed version, and the most read of it: a desktop
          # install's is a few megabytes.
          STATUS_PATH = "/var/lib/dpkg/status"
          STATUS_LIMIT = 256 * 1024 * 1024
          RPM_PATH = "/usr/bin/rpm"
          # What rpm prints for each package that owns a file: its name and version (without the release).
          RPM_QUERY_FORMAT = "%{NAME} %{VERSION}\n" # rubocop:disable Style/FormatStringToken -- rpm's
          # The oldest release this gem loads: 0.9.4, the first with native encrypt and decrypt,
          # wrapped-key sessions and the current wrapped-payload format. A release that fixes a security
          # issue raises it, so a host still carrying an older package is refused rather than used.
          MINIMUM_LIBRARY_VERSION = [0, 9, 4].freeze
          # The first release whose library states its own version.
          FIRST_VERSION_WITH_NOTE = [0, 9, 5].freeze
          # A stated version, as Cargo writes it: unlike a package's, no epoch or revision, and "-" starts
          # a pre-release.
          STATED_VERSION = /\A([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?\z/
          ARCHITECTURES = { "x86_64" => "amd64", "amd64" => "amd64", "x64" => "amd64",
                            "aarch64" => "arm64", "arm64" => "arm64" }.freeze
          MAX_NUMBER = 0xFFFF
          private_constant :STATED_VERSION, :ARCHITECTURES, :MAX_NUMBER

          module_function

          # dpkg's name for the architecture of a process of architecture, or nil: that of the library it
          # can load.
          def architecture(architecture) = ARCHITECTURES[architecture]

          # The Version of the named package's stanza for architecture in status, the contents of dpkg's
          # status file, if that stanza says the package is installed; else nil. dpkg's Status is "want
          # flag state": only the error flag (ok, not reinstreq) and the state (installed: not
          # half-unpacked, not removed with its configuration left behind) say what is on disk. The
          # selection (install, hold, deinstall, purge) is only what apt is to do next - a held package is
          # as installed as any other - so it is not checked.
          def installed(status, package, architecture)
            return nil if package.to_s.empty? || architecture.to_s.empty?

            status.b.gsub("\r\n", "\n").split("\n\n").each do |stanza|
              fields = read_stanza(stanza)
              next unless fields["Package"] == package && fields["Architecture"] == architecture

              state = fields["Status"].to_s.split
              version = fields["Version"].to_s
              return state.size == 3 && state[1..] == %w[ok installed] && !version.empty? ? version : nil
            end
            nil
          end

          # The version in what rpm printed with RPM_QUERY_FORMAT, when exactly one package owns the file
          # and it is one of names. Several owners, another package, or anything that isn't "name
          # version" is no version.
          def owner_version(output, names = RPM_PACKAGES)
            lines = output.b.sub(/\n+\z/, "").split("\n", -1)
            name, version, *rest = lines.first.to_s.split
            version if lines.size == 1 && version && rest.empty? && names.include?(name)
          end

          # text, the version the library at path states in its note, as "major.minor.patch". Refuses the
          # library unless that is MINIMUM_LIBRARY_VERSION or later.
          def require_stated(path, text)
            minimum = MINIMUM_LIBRARY_VERSION.join(".")
            version, prerelease = parse_stated(text)
            if version.nil?
              raise SecurityCheckError,
                    "'#{path}' states a version this gem can't read, #{text.inspect} (expected major.minor.patch), " \
                    "so it can't be shown to be version #{minimum} or later."
            end
            return version.join(".") unless older?(version, prerelease, MINIMUM_LIBRARY_VERSION)

            raise SecurityCheckError,
                  "'#{path}' is HkdfGuard native library version #{text}, older than the minimum this gem accepts " \
                  "(#{minimum}); install a current release."
          end

          # text, a package's version, as "major.minor.patch". Refuses the library at path, which has no
          # version note, unless text is MINIMUM_LIBRARY_VERSION or later and before
          # FIRST_VERSION_WITH_NOTE; nil is a package neither dpkg nor rpm has a record of.
          def require_minimum(path, architecture, text)
            minimum = MINIMUM_LIBRARY_VERSION.join(".")
            if text.nil?
              raise SecurityCheckError,
                    "'#{path}' doesn't state its version, as the library does from " \
                    "#{FIRST_VERSION_WITH_NOTE.join('.')} on, and neither dpkg nor rpm records it as " \
                    "installed by the #{PACKAGE} package for #{architecture} (hkdfguard-libs on Fedora-family RPM " \
                    "distributions), so its version can't be established; this gem accepts only version " \
                    "#{minimum} or later. Install a current #{PACKAGE} package, or the library from a current " \
                    "release's overlay image or tarball."
            end
            version, prerelease = parse(text)
            if version.nil?
              raise SecurityCheckError,
                    "The installed #{PACKAGE} package's version, '#{text}', is not one this gem can read (expected " \
                    "major.minor.patch), so '#{path}' can't be shown to be version #{minimum} or later."
            end
            if older?(version, prerelease, MINIMUM_LIBRARY_VERSION)
              raise SecurityCheckError,
                    "'#{path}' is HkdfGuard native library version #{text} (the installed #{PACKAGE} package), " \
                    "older than the minimum this gem accepts (#{minimum}); install a current release."
            end
            return version.join(".") if older?(version, prerelease, FIRST_VERSION_WITH_NOTE)

            raise SecurityCheckError,
                  "The installed #{PACKAGE} package is version #{text}, but '#{path}' doesn't state its version, as " \
                  "the library does from #{FIRST_VERSION_WITH_NOTE.join('.')} on: the file is not that package's, " \
                  "and may be older. Reinstall the package."
          end

          # Whether version sorts before other: a pre-release sorts before the release it names.
          def older?(version, prerelease, other)
            order = version <=> other
            order.negative? || (order.zero? && prerelease)
          end

          # [[major, minor, patch], prerelease] from the version in the library's note, or nil.
          def parse_stated(text)
            match = STATED_VERSION.match(text.b) or return nil
            version = match.captures.first(3).map { |digits| Integer(digits, 10) }
            [version, !match[4].nil?] if version.max <= MAX_NUMBER
          end

          # [[major, minor, patch], prerelease] from a Debian package version ([epoch:]upstream[-revision]),
          # or nil. prerelease: the upstream version continues with '~', which sorts before the plain
          # version (0.9.2~rc1 is older than 0.9.2). Anything else after the patch number (+build, a
          # fourth field) is at or after it and is ignored.
          def parse(text)
            upstream = text.sub(/\A[^:]*:/, "").sub(/-[^-]*\z/, "")
            match = /\A([0-9]+)\.([0-9]+)\.([0-9]+)(~)?/.match(upstream) or return nil
            version = match.captures.first(3).map { |digits| Integer(digits, 10) }
            [version, !match[4].nil?] if version.max <= MAX_NUMBER
          end

          # A stanza's fields, by name: "Name: value" at the start of a line; a line that starts with a
          # space or tab continues the field above it. None when a field is repeated: dpkg never writes
          # one twice, so what such a stanza means can't be told.
          def read_stanza(stanza)
            stanza.each_line(chomp: true).with_object({}) do |line, fields|
              next if line.start_with?(" ", "\t")

              name, colon, value = line.partition(":")
              next if colon.empty?
              return {} if fields.key?(name)

              fields[name] = value.strip
            end
          end
          private_class_method :read_stanza, :older?
        end
      end
    end
  end
end
