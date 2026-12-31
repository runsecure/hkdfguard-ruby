# frozen_string_literal: true

module HkdfGuard
  module Cache
    # CRC-32C (Castagnoli), as Secret Manager checksums a payload with: reflected polynomial
    # 0x82F63B78, initial value and final XOR 0xFFFFFFFF. Pure Ruby, table-driven; payloads are at
    # most 64 KiB.
    module Crc32c
      TABLE = Array.new(256) do |index|
        8.times.reduce(index) { |crc, _| crc.odd? ? (crc >> 1) ^ 0x82F63B78 : crc >> 1 }
      end.freeze
      private_constant :TABLE

      # The CRC-32C of bytes (a String), as an Integer.
      def self.checksum(bytes)
        crc = 0xFFFFFFFF
        bytes.each_byte { |byte| crc = TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8) }
        crc ^ 0xFFFFFFFF
      end
    end
  end
end
