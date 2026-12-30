# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # Go's duration syntax - "1h30m", "300ms", "2.5s" - which Vault and its environment variables use.
      # Durations are seconds, as a Rational, so nanoseconds survive.
      module GoDuration
        UNITS = { "ns" => 1, "us" => 1_000, "µs" => 1_000, "μs" => 1_000, "ms" => 1_000_000, "s" => 1_000_000_000,
                  "m" => 60_000_000_000, "h" => 3_600_000_000_000 }.freeze
        # The longest duration accepted: what Go's int64 of nanoseconds holds.
        MAX_NANOSECONDS = (2**63) - 1
        private_constant :UNITS

        module_function

        # time.ParseDuration: an optional sign, then one or more decimal numbers each with a unit (ns,
        # us, µs, ms, s, m, h); "0" alone needs none. Seconds, as a Rational. Raises ArgumentError for
        # anything else, or a duration longer than Go's.
        def parse(value)
          raise ArgumentError, "A duration is required." unless value.is_a?(String)

          text = value.dup
          negative = text.start_with?("-")
          text = text[1..] if text.start_with?("-", "+")
          return 0r if text == "0"
          raise ArgumentError, "Invalid duration '#{value}'." if text.empty?

          nanoseconds = 0r
          until text.empty?
            number = text[/\A[0-9.]*/]
            if number.empty? || number == "." || number.count(".") > 1
              raise ArgumentError,
                    "Invalid duration '#{value}'."
            end

            text = text[number.length..]
            unit = text[/\A[^0-9.]*/]
            raise ArgumentError, "Missing unit in duration '#{value}'." if unit.empty?
            raise ArgumentError, "Unknown unit '#{unit}' in duration '#{value}'." unless UNITS.key?(unit)

            text = text[unit.length..]
            nanoseconds += number.to_r * UNITS[unit]
          end
          raise ArgumentError, "The duration '#{value}' is too long." if nanoseconds.floor > MAX_NANOSECONDS

          seconds = Rational(nanoseconds.floor, 1_000_000_000)
          negative ? -seconds : seconds
        end

        # Duration.String: "1h2m3.5s", "5m0s", "1.5ms", "0s", of seconds (any Numeric).
        def format(seconds)
          nanoseconds = (seconds.to_r * 1_000_000_000).truncate
          return "0s" if nanoseconds.zero?

          sign = nanoseconds.negative? ? "-" : ""
          nanoseconds = nanoseconds.abs
          return sign + small(nanoseconds) if nanoseconds < 1_000_000_000

          minutes = nanoseconds / 60_000_000_000
          hours = minutes / 60
          text = +sign
          text << "#{hours}h" if hours.positive?
          text << "#{minutes % 60}m" if minutes.positive?
          text << fraction(nanoseconds % 60_000_000_000, 1_000_000_000) << "s"
        end

        def small(nanoseconds)
          if nanoseconds < 1_000 then "#{nanoseconds}ns"
          elsif nanoseconds < 1_000_000 then "#{fraction(nanoseconds, 1_000)}µs"
          else "#{fraction(nanoseconds, 1_000_000)}ms"
          end
        end
        private_class_method :small

        # value / unit, with as many fractional digits as it needs.
        def fraction(value, unit)
          whole, rest = value.divmod(unit)
          return whole.to_s if rest.zero?

          "#{whole}.#{rest.to_s.rjust(Math.log10(unit).round, '0').sub(/0+\z/, '')}"
        end
        private_class_method :fraction
      end
    end
  end
end
