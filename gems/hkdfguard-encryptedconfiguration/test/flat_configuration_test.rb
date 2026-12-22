# frozen_string_literal: true

require_relative "test_helper"

class FlatConfigurationTest < Minitest::Test
  F = HkdfGuard::EncryptedConfiguration::FlatConfiguration

  def test_flattens_sections_and_arrays_ignoring_case
    flat = F.new("A" => { "B" => "1", c: [2, { "d" => true }] }, "E" => nil)

    assert_equal({ "A:B" => "1", "A:c:0" => "2", "A:c:1:d" => "true", "E" => nil }, flat.to_h)
    assert_equal %w[A:B A:c:0 A:c:1:d E], flat.keys
    assert_equal "1", flat["a:b"]
    assert_equal "true", flat[:"A:C:1:D"]
    assert_nil flat["E"]
    assert flat.key?("e")
    refute flat.key?("missing")
    refute flat.key?(nil)
    assert_nil flat[nil]
    assert_predicate flat, :frozen?
    assert_equal [%w[A:B 1]], F.new("A" => { "B" => "1" }).each.to_a
  end

  def test_refuses_what_isnt_a_document_or_holds_a_path_twice
    assert_raises(ArgumentError) { F.new([1]) }
    assert_raises(ArgumentError) { F.new("A" => "1", "a" => "2") }
  end
end
