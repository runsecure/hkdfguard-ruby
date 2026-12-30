# frozen_string_literal: true

module HkdfGuard
  # Whether a PKCS#12 file is protected by its password, read before OpenSSL opens it: OpenSSL may
  # accept a file with no MAC, and a private key in a plain keyBag, whatever password it is given, so
  # a file that was never protected - or one swapped for such - would load as if it were.
  #
  # Reads the BER where it lies: the file may hold a key in the clear, so nothing longer than an
  # object identifier is copied out of it, but for a constructed OCTET STRING, whose copy is wiped.
  #
  # For the gems that open PKCS#12 files: hkdfguard-options-certificate and
  # hkdfguard-integration-hashicorpvault.
  # @api private
  module Pkcs12Protection
    # Object identifiers, as BER encodes them.
    DATA = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 7, 1].pack("C*").freeze
    KEY_BAG = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 12, 10, 1, 1].pack("C*").freeze
    SAFE_CONTENTS_BAG = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 12, 10, 1, 6].pack("C*").freeze
    VERSION = "\x03".b.freeze

    INTEGER = 0x02
    OCTETS = 0x04
    OBJECT_IDENTIFIER = 0x06
    CONSTRUCTED = 0x20
    SEQUENCE = 0x30

    # How deep safeContentsBags may nest: real files don't nest them at all, and a deeper one is
    # refused rather than read without bound.
    MAX_NESTING = 8
    # The same for values of indefinite length, and an OCTET STRING's parts.
    MAX_BER_DEPTH = 32

    # An element's tag, where its contents start and end, and where the element after it starts.
    Element = Data.define(:tag, :first, :last, :finish)
    class Malformed < StandardError; end
    private_constant :Element, :Malformed

    module_function

    # Nil when pfx (a binary String) carries a MAC and holds no private key in the clear: every key is
    # in a pkcs8ShroudedKeyBag, or in a safe that is itself encrypted. Otherwise why it doesn't, to
    # be put in an exception; never anything read from the file.
    def unprotected(pfx)
      # PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
      version, auth_safe, mac = members(pfx, element(pfx, 0, pfx.bytesize))
      return "it isn't a version 3 PKCS#12 file" unless holds?(pfx, expect(version, INTEGER), VERSION)

      type, content = content_info(pfx, auth_safe)
      return "it has no MAC, so its password protects nothing that is checked" if mac.nil?
      return "its contents are signed with a key, not protected by a password" unless holds?(pfx, type, DATA)

      with_octets(pfx, content) { |data, first, last| check_safes(data, element(data, first, last)) }
    rescue Malformed
      "it isn't a PKCS#12 file"
    end

    # Whether der is a PKCS#8 EncryptedPrivateKeyInfo and nothing else: SEQUENCE { encryptionAlgorithm
    # SEQUENCE { algorithm OBJECT IDENTIFIER, ... }, encryptedData OCTET STRING }. Every private key in
    # the clear starts with an INTEGER instead, its version, and OpenSSL opens one whatever password it
    # is given and whatever a PEM label calls it.
    def encrypted_private_key?(der)
      info = element(der, 0, der.bytesize)
      algorithm, data, *others = members(der, info)
      expect(members(der, algorithm).first, OBJECT_IDENTIFIER)
      expect(data, OCTETS)
      others.empty? && info.finish == der.bytesize
    rescue Malformed
      false
    end

    # AuthenticatedSafe ::= SEQUENCE OF ContentInfo. Only a plain data ContentInfo is readable without
    # the password; encryptedData and envelopedData are protected.
    def check_safes(data, safes)
      first_reason(members(data, safes)) do |safe|
        type, content = content_info(data, safe)
        next unless holds?(data, type, DATA)

        with_octets(data, content) { |bags, first, last| check_bags(bags, element(bags, first, last), 0) }
      end
    end

    # SafeContents ::= SEQUENCE OF SafeBag; SafeBag ::= SEQUENCE { bagId, [0] EXPLICIT bagValue,
    # attributes }. A safeContentsBag's value is itself a SafeContents, looked in as the outer one is:
    # whether OpenSSL honours a key nested there or not, it isn't protected by the password.
    def check_bags(data, bags, depth)
      first_reason(members(data, bags)) do |bag|
        id, value = members(data, bag)
        expect(id, OBJECT_IDENTIFIER)
        if holds?(data, id, KEY_BAG)
          next "it holds a private key in the clear (a keyBag), not encrypted under its password"
        end
        next unless holds?(data, id, SAFE_CONTENTS_BAG)
        next "its bags are nested too deeply to check" if depth >= MAX_NESTING

        check_bags(data, inside(data, value), depth + 1)
      end
    end

    def first_reason(elements)
      elements.each do |element|
        reason = yield element
        return reason if reason
      end
      nil
    end

    # ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content OPTIONAL }: its type, and the
    # content inside [0], nil when there is none.
    def content_info(data, info)
      type, content = members(data, info)
      [expect(type, OBJECT_IDENTIFIER), content && inside(data, content)]
    end

    # Yields the String an OCTET STRING's contents are in, and where they start and end: data itself
    # when it is primitive, else (BER's constructed form) a copy, wiped after. Nil without octets.
    def with_octets(data, octets)
      return nil if octets.nil?
      return yield(data, octets.first, octets.last) if octets.tag == OCTETS

      # As long as every part together at most, so filling it never moves it and leaves a copy behind.
      copy = "\0".b * (octets.last - octets.first)
      begin
        yield copy, 0, gather(data, octets, copy, 0, 0)
      ensure
        ArrayUtility.zero_memory(copy)
      end
    end

    # Copies the parts of a constructed OCTET STRING into copy from at; returns where they end.
    def gather(data, octets, copy, at, depth)
      raise Malformed if depth > MAX_BER_DEPTH

      each_member(data, expect(octets, OCTETS | CONSTRUCTED)) do |part|
        if part.tag == OCTETS
          length = part.last - part.first
          # Never byteslice, whose result can share data's buffer and outlive its wipe.
          copy.bytesplice(at, length, data, part.first, length)
          at += length
        else
          at = gather(data, part, copy, at, depth + 1)
        end
      end
      at
    end

    # The elements of a SEQUENCE.
    def members(data, sequence)
      found = []
      each_member(data, expect(sequence, SEQUENCE)) { |member| found << member }
      found
    end

    def each_member(data, parent)
      at = parent.first
      while at < parent.last
        member = element(data, at, parent.last)
        yield member
        at = member.finish
      end
    end

    # The element inside an EXPLICIT tag.
    def inside(data, explicit)
      raise Malformed if explicit.nil?

      element(data, explicit.first, explicit.last)
    end

    def expect(element, tag)
      raise Malformed unless element&.tag == tag

      element
    end

    # Whether element's contents are bytes. Copies them only when they are as few.
    def holds?(data, element, bytes)
      length = element.last - element.first
      length == bytes.bytesize && data.byteslice(element.first, length) == bytes
    end

    # The BER element at first, which must end by last.
    def element(data, first, last, depth = 0)
      raise Malformed if first + 2 > last || depth > MAX_BER_DEPTH

      tag = data.getbyte(first)
      raise Malformed if tag & 0x1F == 0x1F # a tag of several bytes: PKCS#12 has none

      length = data.getbyte(first + 1)
      return indefinite(data, tag, first + 2, last, depth) if length == 0x80

      start = first + 2
      if length > 0x80
        size = length & 0x7F
        raise Malformed if size > 4 || start + size > last

        length = size.times.reduce(0) { |sum, i| (sum << 8) | data.getbyte(start + i) }
        start += size
      end
      raise Malformed if start + length > last

      Element.new(tag, start, start + length, start + length)
    end

    # An element of indefinite length, ended by two zero bytes where an element would start.
    def indefinite(data, tag, start, last, depth)
      raise Malformed if tag.nobits?(CONSTRUCTED)

      at = start
      until at + 2 <= last && data.getbyte(at).zero? && data.getbyte(at + 1).zero?
        at = element(data, at, last, depth + 1).finish
      end
      Element.new(tag, start, at, at + 2)
    end

    private_class_method :check_safes, :check_bags, :first_reason, :content_info, :with_octets, :gather, :members,
                         :each_member, :inside, :expect, :holds?, :element, :indefinite
  end
end
