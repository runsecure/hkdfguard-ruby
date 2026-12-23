# frozen_string_literal: true

require "test_helper"
require_relative "../../../test/support/heap_scan"

# The L26 sweep (second review): each place a secret-bearing String was copied in a way that shares
# its buffer - .b, dup, a byteslice covering a whole chunk, JSON.parse - so that wiping both Strings
# left the buffer, secret included, to the garbage collector. Each test builds its input past Ruby's
# embedded-string size (where sharing starts), runs one step, wipes what the library and the test
# hold, and scans the heap for the secret.
class BufferSharingTest < Minitest::Test
  V = VaultTest::V
  Scan = HkdfGuardTest::HeapScan
  PAD = "x" * 1_000

  def setup
    @protector, = VaultTest.protector
  end

  def zero(*strings) = strings.each { |string| HkdfGuard::ArrayUtility.zero_memory(string) }

  # A body over the embedded size with the secret in it, the secret wiped once built in.
  def body_with(secret)
    (+'{"value":"' << secret << %(","pad":"#{PAD}"})).tap { zero(secret) }
  end

  def assert_no_copy_left(&)
    secret = Scan.secret

    assert_equal 0, Scan.copies_left(secret) { yield secret }
  end

  def test_write_from_io_reads_into_a_buffer_of_its_own
    client = V::VaultClient.allocate
    client.define_singleton_method(:write_from_bytes) { |*| nil }
    assert_no_copy_left do |secret|
      source = body_with(secret)
      client.write_from_io("secret/x", StringIO.new(source))
      zero(source)
    end
  end

  def test_a_request_body_is_wiped_whole
    client = V::VaultClient.allocate
    client.define_singleton_method(:send_bytes) { |*| nil }
    assert_no_copy_left do |secret|
      value = +"" << secret
      zero(secret)
      client.perform("POST", "/v1/secret/x", { "value" => value, "pad" => PAD })
      zero(value)
    end
  end

  def test_a_parsed_response_body_is_wiped_whole
    assert_no_copy_left do |secret|
      parsed = V::VaultJson.parse(body_with(secret), @protector, "The body")
      zero(parsed.value["value"])
    end
  end

  def test_the_transport_appends_a_whole_chunk_without_sharing_it
    transport = V::HttpTransport.allocate
    http = Object.new
    http.define_singleton_method(:read_timeout=) { |_| nil }
    assert_no_copy_left do |secret|
      response = fake_response(body_with(secret))
      zero(transport.send(:read, http, response, nil, 10_000).body)
    end
  end

  def test_a_pem_is_copied_without_sharing_it
    options = V::VaultTlsOptions.new
    assert_no_copy_left do |secret|
      pem = +"-----BEGIN PRIVATE KEY-----\n" << secret << "\n#{PAD}\n-----END PRIVATE KEY-----\n"
      zero(secret)

      options.send(:read_pem, nil, pem) { |copy| assert_equal pem.bytesize, copy.bytesize }
      zero(pem)
    end
  end

  def test_a_long_token_is_checked_and_protected_without_sharing_it
    assert_no_copy_left do |secret|
      token = +"hvs." << secret << PAD
      zero(secret)
      V::StaticVaultToken.protect(@protector, token)
    end
  end

  private

  # A Net::HTTP response yielding chunk as its body: the one chunk, fitting the limit.
  def fake_response(chunk)
    response = Object.new
    response.define_singleton_method(:content_length) { nil }
    response.define_singleton_method(:read_body) { |&block| block.call(chunk) }
    response.define_singleton_method(:each_header) { |&_| nil }
    response.define_singleton_method(:code) { "200" }
    response.define_singleton_method(:message) { "OK" }
    response
  end
end
