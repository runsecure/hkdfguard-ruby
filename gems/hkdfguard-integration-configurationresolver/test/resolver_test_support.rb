# frozen_string_literal: true

module ResolverTestSupport
  R = HkdfGuard::Integration::ConfigurationResolver

  CAFE = "caf\u00e9"
  E_ACUTE = "\u00e9"
  U_DIAERESIS = "\u00fc"
  I_DIAERESIS = "\u00ef"
  CHECK_MARK = "\u2713"
  LEFT_GUILLEMET = "\u00ab"
  RIGHT_GUILLEMET = "\u00bb"
  REPLACEMENT = "\uFFFD"

  # Values from a Hash of Strings, written as their UTF-8 bytes.
  class DictValueProvider < R::ValueProviderBase
    def initialize(values)
      super()
      @values = values
    end

    def try_get_bytes(key, destination, offset)
      value = @values[key]
      return [R::ValueStatus::NOT_FOUND, 0] if value.nil?

      bytes = value.b
      return [R::ValueStatus::DESTINATION_TOO_SMALL, 0] if bytes.bytesize > destination.bytesize - offset

      destination.write(bytes, offset)
      [R::ValueStatus::FOUND, bytes.bytesize]
    end

    protected

    def find_byte_count(key) = @values[key]&.bytesize
  end

  # A DictValueProvider recording each try_get_bytes key and the room it was given, that refuses to
  # give a value as a String.
  class SpyValueProvider < DictValueProvider
    attr_reader :calls, :rooms

    def initialize(values)
      super
      @calls = []
      @rooms = []
    end

    def try_get_bytes(key, destination, offset)
      @calls << key
      @rooms << (destination.bytesize - offset)
      super
    end

    def try_get_value(_key) = raise("values must never be read as Strings")
  end

  # A provider whose try_get_bytes raises error.
  class FailingValueProvider
    include R::ValueProvider

    def initialize(error) = @error = error
    def try_get_value(_key) = raise(@error)
    def try_get_bytes(_key, _destination, _offset) = raise(@error)
  end

  # Resolves after reading the keys of the source itself, and of also_allowed.
  class ReadingResolver
    def initialize(token, *providers, also_allowed: [], **)
      @reader = R::ConfigurationItemReader.new(token)
      @also_allowed = also_allowed
      @resolver = R::ConfigurationItemResolver.new(token, @reader, *providers, **)
    end

    def resolve(source, destination)
      texts = [source.is_a?(HkdfGuard::SecretBuffer) ? source.read : source, *@also_allowed]
      @reader.read_keys_all(texts)
      @resolver.resolve(source, destination)
    end
  end

  module_function

  # source as a String, as UTF-8 bytes, and as a SecretBuffer.
  def both(source) = [source.dup, source.b, HkdfGuard::SecretBuffer.from(source.b, keep_source: true)]

  # A SecretBuffer of length bytes, each "#".
  def filled(length) = HkdfGuard::SecretBuffer.from("#" * length)

  def resolve_to_s(resolver, source, length = 256)
    destination = filled(length)
    written = resolver.resolve(source, destination)
    destination.read(0, written).force_encoding(Encoding::UTF_8)
  ensure
    destination.close
  end
end
