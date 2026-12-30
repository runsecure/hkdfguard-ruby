# frozen_string_literal: true

require "test_helper"

class GoDurationTest < Minitest::Test
  D = VaultTest::V::GoDuration

  def test_parses_go_durations
    { "0" => 0, "+0" => 0, "-0" => 0, "1s" => 1, "1.5s" => 1.5r, "300ms" => 3/10r, "1h30m" => 5400, "-2m" => -120,
      "1us" => 1/1_000_000r, "1µs" => 1/1_000_000r, "1μs" => 1/1_000_000r, "5ns" => 5/1_000_000_000r,
      "1h2m3.5s" => 7447/2r, ".5s" => 1/2r, "2.s" => 2, "+3s" => 3 }.each do |text, seconds|
      assert_equal seconds, D.parse(text), text
    end
  end

  def test_refuses_what_go_refuses
    { "" => "Invalid duration ''.", "-" => "Invalid duration '-'.", "1" => "Missing unit in duration '1'.",
      "s" => "Invalid duration 's'.", "1x" => "Unknown unit 'x' in duration '1x'.",
      "..1s" => "Invalid duration '..1s'.",
      "1.2.3s" => "Invalid duration '1.2.3s'.", ".s" => "Invalid duration '.s'.",
      "9999999999h" => "The duration '9999999999h' is too long." }.each do |text, message|
      assert_equal message, assert_raises(ArgumentError) { D.parse(text) }.message
    end
    assert_equal "A duration is required.", assert_raises(ArgumentError) { D.parse(5) }.message
  end

  def test_formats_as_go_does
    { 0 => "0s", 1 => "1s", 1.5 => "1.5s", 90 => "1m30s", 3600 => "1h0m0s", 3723.5r => "1h2m3.5s", -2 => "-2s",
      1/1000r => "1ms", 15/10_000r => "1.5ms", 2/1_000_000r => "2µs", 25/100_000r => "250µs", 25/10_000_000r => "2.5µs",
      7/1_000_000_000r => "7ns", 300 => "5m0s", 61.25 => "1m1.25s" }.each do |seconds, text|
      assert_equal text, D.format(seconds), seconds.to_s
    end
  end

  def test_round_trips
    ["1h2m3.5s", "5m0s", "1.5ms", "250µs", "7ns", "-1m30s"].each { |text| assert_equal text, D.format(D.parse(text)) }
  end
end
