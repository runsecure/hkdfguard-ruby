# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      module Linux
        # Reads what the Linux loader needs from a 64-bit little-endian ELF file: its interpreter
        # (PT_INTERP), the names it depends on (DT_NEEDED), its library search paths (DT_RPATH,
        # DT_RUNPATH) and the version the native library states in a note (PT_NOTE). Every region read is bounded, and
        # anything malformed is refused rather than guessed at. read is (offset, count) -> exactly
        # count bytes, or nil when the file is shorter.
        module Elf
          HEADER_SIZE = 64
          PROGRAM_HEADER_SIZE = 56
          DYNAMIC_ENTRY_SIZE = 16
          MAX_PROGRAM_HEADERS = 4096
          MAX_SEGMENT_BYTES = 1 << 20
          # PT_INTERP is a path: PATH_MAX.
          MAX_INTERPRETER_BYTES = 4096
          PT_LOAD = 1
          PT_DYNAMIC = 2
          PT_INTERP = 3
          PT_NOTE = 4
          NOTE_HEADER_SIZE = 12
          # The owner and type of the note holding the native library's version.
          VERSION_NOTE_NAME = "HKDFGuard\0".b.freeze
          VERSION_NOTE_TYPE = 1
          DT_NULL = 0
          DT_NEEDED = 1
          DT_STRTAB = 5
          DT_STRSZ = 10
          DT_RPATH = 15
          DT_RUNPATH = 29
          INT64_MAX = (2**63) - 1

          module_function

          # The interpreter path, or nil for a statically linked file.
          def read_interpreter(path, read)
            table, entry_size, count = program_headers(path, read)
            count.times do |i|
              entry = table.byteslice(i * entry_size, entry_size)
              next unless entry.unpack1("V") == PT_INTERP

              offset = to_offset(path, entry.unpack1("Q<", offset: 8))
              size = entry.unpack1("Q<", offset: 32)
              unless size.between?(1, MAX_INTERPRETER_BYTES)
                raise malformed(path, "its interpreter path is empty or implausibly long")
              end

              raw = region(path, read, offset, size, "interpreter path")
              ending = raw.index("\0")
              if ending.nil? || ending.zero?
                raise malformed(path,
                                "its interpreter path is not a NUL-terminated string")
              end

              return raw.byteslice(0, ending).force_encoding(Encoding::UTF_8)
            end
            nil
          end

          # The version the native library states in its own note: owner "HKDFGuard", type 1, the version
          # as text (hkdfguard-native-linux, src/version_note.rs). nil for a file without one, as every
          # release before 0.9.5 is. Malformed notes, or two version notes, are refused.
          def read_version_note(path, read)
            table, entry_size, count = program_headers(path, read)
            versions = count.times.flat_map do |i|
              entry = table.byteslice(i * entry_size, entry_size)
              next [] unless entry.unpack1("V") == PT_NOTE

              offset = to_offset(path, entry.unpack1("Q<", offset: 8))
              size = to_size(path, entry.unpack1("Q<", offset: 32), "note segment")
              # A note's name and contents are each padded to the segment's alignment, 4 or 8.
              alignment = entry.unpack1("Q<", offset: 48) == 8 ? 8 : 4
              version_notes(path, region(path, read, offset, size, "note segment"), alignment)
            end
            raise malformed(path, "it states its version twice") if versions.size > 1

            versions.first
          end

          # The contents of every version note in segment.
          def version_notes(path, segment, alignment)
            versions = []
            at = 0
            while at < segment.bytesize
              left = segment.bytesize - at
              raise malformed(path, "a note is cut short") if left < NOTE_HEADER_SIZE

              name_size, contents_size, type = segment.unpack("V3", offset: at)
              contents_at = (NOTE_HEADER_SIZE + name_size).ceildiv(alignment) * alignment
              ending = contents_at + contents_size
              raise malformed(path, "a note runs past its segment") if ending > left

              if type == VERSION_NOTE_TYPE && segment.byteslice(at + NOTE_HEADER_SIZE, name_size) == VERSION_NOTE_NAME
                versions << segment.byteslice(at + contents_at, contents_size)
              end
              at += ending.ceildiv(alignment) * alignment
            end
            versions
          end

          # The names in the file's DT_NEEDED entries, in order.
          def read_needed(path, read) = read_dynamic(path, read)[:needed]

          # What the file's dynamic section names: needed (its DT_NEEDED names, in order), and rpath and
          # runpath (its DT_RPATH and DT_RUNPATH, nil when it has none).
          def read_dynamic(path, read)
            loads, dynamic = segments(path, read)
            return { needed: [], rpath: nil, runpath: nil } if dynamic.nil?

            entries = dynamic_entries(path, read, dynamic)
            names = entries[:needed] + entries.values_at(:rpath, :runpath).compact
            return { needed: [], rpath: nil, runpath: nil } if names.empty?
            if entries[:string_table].nil? || entries[:string_size].nil?
              raise malformed(path,
                              "it names dependencies but has no string table")
            end

            strings = string_table_bytes(path, read, loads, entries[:string_table], entries[:string_size])
            name = ->(at) { at && string_at(path, strings, at) }
            { needed: entries[:needed].map(&name), rpath: name.call(entries[:rpath]),
              runpath: name.call(entries[:runpath]) }
          end

          def string_at(path, strings, at)
            ending = at < strings.bytesize ? strings.index("\0", at) : nil
            raise malformed(path, "a dependency name runs past its string table") if ending.nil?

            strings.byteslice(at, ending - at).force_encoding(Encoding::UTF_8)
          end

          # [[virtual address, file size, offset] per PT_LOAD], and [offset, size] of PT_DYNAMIC or nil.
          def segments(path, read)
            table, entry_size, count = program_headers(path, read)
            loads = []
            dynamic = nil
            count.times do |i|
              entry = table.byteslice(i * entry_size, entry_size)
              type = entry.unpack1("V")
              offset = to_offset(path, entry.unpack1("Q<", offset: 8))
              address = entry.unpack1("Q<", offset: 16)
              file_size = entry.unpack1("Q<", offset: 32)
              if type == PT_LOAD
                loads << [address, file_size, offset]
              elsif type == PT_DYNAMIC
                dynamic = [offset, to_size(path, file_size, "dynamic segment")]
              end
            end
            [loads, dynamic]
          end

          def dynamic_entries(path, read, (offset, size))
            entries = region(path, read, offset, size - (size % DYNAMIC_ENTRY_SIZE), "dynamic segment")
            found = { needed: [] }
            (entries.bytesize / DYNAMIC_ENTRY_SIZE).times do |i|
              tag, value = entries.unpack("q<Q<", offset: i * DYNAMIC_ENTRY_SIZE)
              break if tag == DT_NULL

              case tag
              when DT_NEEDED then found[:needed] << value
              when DT_STRTAB then found[:string_table] = value
              when DT_STRSZ then found[:string_size] = value
              when DT_RPATH then found[:rpath] = value
              when DT_RUNPATH then found[:runpath] = value
              end
            end
            found
          end

          # DT_STRTAB is a virtual address; the PT_LOAD segment containing it maps it to the file.
          def string_table_bytes(path, read, loads, address, size)
            containing = loads.find { |(start, file_size, _)| address >= start && address - start < file_size }
            raise malformed(path, "its string table lies outside every loaded segment") if containing.nil?

            start, _, offset = containing
            region(path, read, to_offset(path, offset + (address - start)), to_size(path, size, "string table"),
                   "string table")
          end

          # Validates the ELF header: [the program header table, one entry's size, the entry count].
          def program_headers(path, read)
            header = region(path, read, 0, HEADER_SIZE, "ELF header")
            raise malformed(path, "it is not an ELF file") unless header.start_with?("\x7FELF".b)
            unless header.getbyte(4) == 2 && header.getbyte(5) == 1
              raise malformed(path,
                              "it is not a 64-bit little-endian ELF file")
            end

            offset = to_offset(path, header.unpack1("Q<", offset: 32))
            entry_size, count = header.unpack("v2", offset: 54)
            if entry_size < PROGRAM_HEADER_SIZE || !count.between?(1, MAX_PROGRAM_HEADERS)
              raise malformed(path, "its program header table is malformed")
            end

            # Both fields are 16-bit, so their product can reach 256 MB: bounded before it is read.
            size = to_size(path, entry_size * count, "program header table")
            [region(path, read, offset, size, "program headers"), entry_size, count]
          end

          def region(path, read, offset, count, what)
            bytes = read.call(offset, count)
            raise malformed(path, "its #{what} runs past the end of the file") unless bytes && bytes.bytesize == count

            bytes.b
          end

          def to_offset(path, value)
            raise malformed(path, "a file offset is out of range") if value > INT64_MAX

            value
          end

          def to_size(path, value, what)
            raise malformed(path, "its #{what} is implausibly large") if value > MAX_SEGMENT_BYTES

            value
          end

          def malformed(path, reason)
            SecurityCheckError.new("'#{path}' is not a well-formed ELF shared object: #{reason}.")
          end

          private_class_method :version_notes, :segments, :dynamic_entries, :string_table_bytes, :string_at,
                               :program_headers, :region, :to_offset, :to_size, :malformed
        end
      end
    end
  end
end
