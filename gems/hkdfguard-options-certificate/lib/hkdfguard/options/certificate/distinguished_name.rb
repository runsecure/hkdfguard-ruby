# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # A distinguished name, decoded: its relative distinguished names in the order it is written - most
      # specific first, "CN=api.example.com, O=Contoso" - each one or more attributes. Parsed from
      # configuration (.parse) or read from a certificate (.of), compared whole ignoring case (#matches?),
      # and rendered as .NET and Windows render it (#to_s).
      class DistinguishedName
        # The attribute keywords a configured subject may use, as Windows' CertStrToName and .NET accept
        # them, upper-cased.
        KEYWORDS = {
          "CN" => "2.5.4.3", "SN" => "2.5.4.4", "SERIALNUMBER" => "2.5.4.5", "C" => "2.5.4.6", "L" => "2.5.4.7",
          "S" => "2.5.4.8", "ST" => "2.5.4.8", "STREET" => "2.5.4.9", "O" => "2.5.4.10", "OU" => "2.5.4.11",
          "T" => "2.5.4.12", "TITLE" => "2.5.4.12", "DESCRIPTION" => "2.5.4.13", "POSTALCODE" => "2.5.4.17",
          "G" => "2.5.4.42", "GN" => "2.5.4.42", "GIVENNAME" => "2.5.4.42", "I" => "2.5.4.43", "INITIALS" => "2.5.4.43",
          "DNQUALIFIER" => "2.5.4.46", "DC" => "0.9.2342.19200300.100.1.25", "UID" => "0.9.2342.19200300.100.1.1",
          "E" => "1.2.840.113549.1.9.1", "EMAIL" => "1.2.840.113549.1.9.1", "EMAILADDRESS" => "1.2.840.113549.1.9.1",
          "UNSTRUCTUREDNAME" => "1.2.840.113549.1.9.2", "UNSTRUCTUREDADDRESS" => "1.2.840.113549.1.9.8"
        }.freeze
        # The keyword each type is written with.
        NAMES = {
          "2.5.4.3" => "CN", "2.5.4.4" => "SN", "2.5.4.5" => "SERIALNUMBER", "2.5.4.6" => "C", "2.5.4.7" => "L",
          "2.5.4.8" => "S", "2.5.4.9" => "STREET", "2.5.4.10" => "O", "2.5.4.11" => "OU", "2.5.4.12" => "T",
          "2.5.4.13" => "DESCRIPTION", "2.5.4.17" => "PostalCode", "2.5.4.42" => "G", "2.5.4.43" => "I",
          "2.5.4.46" => "DNQualifier", "0.9.2342.19200300.100.1.25" => "DC", "0.9.2342.19200300.100.1.1" => "UID",
          "1.2.840.113549.1.9.1" => "E", "1.2.840.113549.1.9.2" => "unstructuredName"
        }.freeze
        # How each string type a certificate may use is decoded.
        STRING_ENCODINGS = {
          OpenSSL::ASN1::UTF8String => Encoding::UTF_8, OpenSSL::ASN1::PrintableString => Encoding::UTF_8,
          OpenSSL::ASN1::IA5String => Encoding::UTF_8, OpenSSL::ASN1::NumericString => Encoding::UTF_8,
          OpenSSL::ASN1::ISO64String => Encoding::UTF_8, OpenSSL::ASN1::T61String => Encoding::ISO_8859_1,
          OpenSSL::ASN1::BMPString => Encoding::UTF_16BE, OpenSSL::ASN1::UniversalString => Encoding::UTF_32BE
        }.freeze
        SEPARATORS = [",", ";", "+"].freeze

        # One type=value. value is a String; bytes is true for a value that isn't a string type, which
        # value then holds the DER of, and no configured value matches.
        Attribute = Struct.new(:oid, :value, :bytes) do
          def matches?(other)
            oid == other.oid && bytes == other.bytes &&
              (bytes ? value == other.value : DistinguishedName.fold(value) == DistinguishedName.fold(other.value))
          end

          def to_s = "#{NAMES.fetch(oid) { "OID.#{oid}" }}=#{DistinguishedName.quote(self)}"
        end

        attr_reader :rdns

        def initialize(rdns)
          @rdns = rdns.map(&:freeze).freeze
          freeze
        end

        # Parses a distinguished name as configuration writes it: "CN=api.example.com, O=Contoso".
        # Relative names are separated by "," or ";", attributes within one by "+"; a type is a keyword
        # (CN, O, OU, L, S, C, E, DC, ...) or a dotted OID, optionally "OID."-prefixed; a value may be
        # double-quoted, and "\" escapes the next character or two hex digits. Space around types and
        # values is ignored. Raises ArgumentError for text that isn't a distinguished name.
        def self.parse(text)
          unless text.is_a?(String) && text.valid_encoding?
            raise ArgumentError,
                  "Not a distinguished name: it isn't text."
          end

          new(Parser.new(text.encode(Encoding::UTF_8)).parse)
        rescue EncodingError
          raise ArgumentError, "Not a distinguished name: it isn't text."
        end

        # A certificate's subject (or issuer), an OpenSSL::X509::Name, most specific relative name first:
        # a certificate encodes it the other way round, so it is reversed as it is read, as .NET's
        # X500DistinguishedName.Name and Windows render it.
        def self.of(name)
          new(OpenSSL::ASN1.decode(name.to_der).value.reverse.map do |rdn|
            rdn.value.map { |pair| attribute(pair.value[0].oid, pair.value[1]) }
          end)
        end

        def self.attribute(oid, element)
          encoding = STRING_ENCODINGS[element.class]
          return Attribute.new(oid, element.to_der.b.freeze, true) unless encoding

          text = element.value.dup.force_encoding(encoding)
          text = text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace) unless encoding == Encoding::UTF_8
          Attribute.new(oid, text.scrub("\uFFFD").freeze, false)
        end
        private_class_method :attribute

        # text, ignoring the case of ASCII letters only. .NET's OrdinalIgnoreCase folds other letters too,
        # but then "CN=apı.example.com" (a dotless ı) matches "CN=API.EXAMPLE.COM"; folding ASCII alone
        # keeps a subject that only looks like the configured one from matching it.
        def self.fold(text) = text.upcase(:ascii)

        # attribute's value as .NET and Windows write it: quoted when it holds a separator, a quote or
        # surrounding space; a value that isn't a string as "#" and its DER in hex.
        def self.quote(attribute)
          value = attribute.value
          return "##{value.unpack1('H*').upcase}" if attribute.bytes
          return value unless value != value.strip || value.match?(/[,;+="\\<>#\n]/)

          "\"#{value.gsub('"', '""')}\""
        end

        # Whether the two are the same name: the same relative names in the same order, each with the
        # same attributes - in any order within it, as a SET OF is - each value compared decoded and
        # ignoring case. Never a substring: "CN=api" doesn't match "CN=api.example.com".
        def matches?(other)
          rdns.length == other.rdns.length && rdns.zip(other.rdns).all? { |mine, theirs| same_set?(mine, theirs) }
        end

        def to_s = rdns.map { |rdn| rdn.join(" + ") }.join(", ")

        def inspect = "#<#{self.class.name} #{self}>"

        private

        def same_set?(mine, theirs)
          return false unless mine.length == theirs.length

          unmatched = theirs.dup
          mine.all? do |attribute|
            index = unmatched.index { |candidate| attribute.matches?(candidate) }
            index && unmatched.delete_at(index)
          end
        end

        # Reads text's attributes one by one.
        class Parser
          def initialize(text)
            @text = text
          end

          def parse
            rdns = []
            current = []
            rest = @text
            loop do
              attribute, rest, separator = attribute(rest)
              current << attribute
              next if separator == "+"

              rdns << current
              current = []
              return rdns if separator.empty?
            end
          end

          private

          # One type=value from the start of text: the attribute, what follows its separator, and the
          # separator ("," ";" "+"), or "" at the end.
          def attribute(text)
            equals = text.index("=") or raise ArgumentError, "Not a distinguished name: an attribute has no '='."
            oid = attribute_type(text[0, equals].strip)
            value, rest, separator = Value.new(text[(equals + 1)..].sub(/\A +/, "")).read
            [Attribute.new(oid, value.freeze, false), rest, separator]
          end

          def attribute_type(keyword)
            KEYWORDS.fetch(keyword.upcase) do
              dotted = keyword.length > 4 && keyword[0, 4].casecmp?("OID.") ? keyword[4..] : keyword
              parts = dotted.split(".", -1)
              unless parts.length >= 2 && parts.all? { |part| part.match?(/\A[0-9]+\z/) }
                raise ArgumentError, "Not a distinguished name: '#{keyword}' isn't an attribute type."
              end

              parts.map { |part| Integer(part, 10).to_s }.join(".")
            end
          end
        end
        private_constant :Parser

        # One value, from the start of the text after its "=".
        class Value
          def initialize(text)
            @chars = text.chars
            @quoted = @chars.first == '"'
            @parts = []
            # The length of @parts up to its last non-space, unescaped character: an unquoted value
            # loses its trailing spaces, but not escaped ones.
            @trailing = 0
          end

          # [the value, what follows its separator, the separator or ""]
          def read
            i = @quoted ? 1 : 0
            while i < @chars.length
              result, i = step(i)
              return result if result
            end
            raise ArgumentError, "Not a distinguished name: a quoted value has no closing quote." if @quoted

            [joined(@trailing), "", ""]
          end

          private

          def step(index)
            c = @chars[index]
            return escape(index) if c == "\\"
            return close(index) if @quoted && c == '"'
            return [[joined(@trailing), rest(index + 1), c], index] if !@quoted && SEPARATORS.include?(c)

            @parts << c
            @trailing = @parts.length if c != " " || @quoted
            [nil, index + 1]
          end

          def escape(index)
            raise ArgumentError, "Not a distinguished name: it ends in an escape." if index + 1 >= @chars.length

            if @chars[index + 1].match?(/\A\h\z/) && @chars[index + 2]&.match?(/\A\h\z/)
              # \XX is one byte; a run of them is UTF-8, so it is collected as bytes and decoded on joining.
              @parts << Integer(@chars[index + 1] + @chars[index + 2], 16)
              index += 3
            else
              @parts << @chars[index + 1]
              index += 2
            end
            @trailing = @parts.length
            [nil, index]
          end

          def close(index)
            # "" is a quote, as Windows writes one.
            if @chars[index + 1] == '"'
              @parts << '"'
              @trailing = @parts.length
              return [nil, index + 2]
            end

            after = rest(index + 1).sub(/\A +/, "")
            return [[joined(@parts.length), "", ""], index] if after.empty?
            unless SEPARATORS.include?(after[0])
              raise ArgumentError, "Not a distinguished name: text follows a quoted value."
            end

            [[joined(@parts.length), after[1..], after[0]], index]
          end

          def rest(index) = @chars[index..].join

          # The first length parts as text: runs of escaped bytes decoded as UTF-8, or Latin-1 for bytes
          # that aren't.
          def joined(length)
            @parts.first(length).slice_when { |a, b| a.is_a?(Integer) != b.is_a?(Integer) }.map do |run|
              run.first.is_a?(Integer) ? decode(run.pack("C*")) : run.join
            end.join.encode(Encoding::UTF_8)
          end

          def decode(bytes)
            utf8 = bytes.dup.force_encoding(Encoding::UTF_8)
            utf8.valid_encoding? ? utf8 : bytes.force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8)
          end
        end
        private_constant :Value
      end
    end
  end
end
