# frozen_string_literal: true

require_relative "test_helper"
require_relative "../../../test/support/slow_peers"

class LimitedHttpTest < Minitest::Test
  L = HkdfGuard::Cache::LimitedHttp
  Peer = HkdfGuardTest::SlowPeer
  CLOCK = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }

  def setup = @peers = []
  def teardown = @peers.each(&:close)

  def peer(made) = made.tap { |p| @peers << p }

  def plain(port)
    http = L.new("127.0.0.1", port, nil)
    http.read_timeout = 5
    http.max_retries = 0
    http
  end

  def elapsed
    started = CLOCK.call
    yield
    CLOCK.call - started
  end

  # L31 (second review): a proxy's reply to CONNECT is read before the connection has a socket to cut;
  # the watchdog raises into the connecting thread instead.
  def test_a_trickling_reply_to_connect_ends_at_the_deadline
    proxy = peer(Peer.trickling_proxy)
    http = L.new("store.example", 443, "127.0.0.1", proxy.port)
    http.use_ssl = true
    http.read_timeout = 1
    watchdog = L::Watchdog.new(http, CLOCK.call + 0.6, CLOCK)

    took = elapsed { assert_raises(L::DeadlinePassed) { http.start } }

    assert_predicate watchdog, :fired?
    assert_operator took, :<, 3, "a header every 0.2 s kept it going for #{took} s"
  ensure
    watchdog&.stop
  end

  # L30 (second review): a chunk-size line with no line break is refused at the line limit, not
  # buffered whole.
  def test_a_line_past_the_head_longer_than_the_limit_is_refused
    server = peer(Peer.endless_line("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 4 * L::MAX_LINE_BYTES))
    http = plain(server.port)
    error = assert_raises(Net::HTTPBadResponse) do
      http.start do
        http.head_budget = L::MAX_HEAD_BYTES
        http.request(Net::HTTP::Get.new("/")) do |response|
          http.head_budget = nil
          response.read_body { |_| nil }
        end
      end
    end

    assert_equal "a line of the response is longer than #{L::MAX_LINE_BYTES} bytes", error.message
  end

  def test_a_head_longer_than_the_budget_is_refused
    server = peer(Peer.endless_line("HTTP/1.1 200 OK\r\nX-Long: ", 2 * L::MAX_HEAD_BYTES))
    http = plain(server.port)
    error = assert_raises(Net::HTTPBadResponse) do
      http.start do
        http.head_budget = L::MAX_HEAD_BYTES
        http.request(Net::HTTP::Get.new("/"))
      end
    end

    assert_equal "the response's status line and headers are longer than #{L::MAX_HEAD_BYTES} bytes", error.message
  end

  # A deadline that passes just as connecting ends is still raised inside connect, which closes the
  # socket it had just made; it never lands in the exchange.
  def test_a_deadline_passing_as_connecting_ends_closes_the_new_socket
    server = peer(Peer.new { |socket| socket.write("HTTP/1.1 204 No Content\r\n\r\n") })
    late = Class.new(L) do
      attr_reader :made

      private

      def on_connect
        super
        @made = @socket
        cut!
        sleep 5
      end
    end
    http = late.new("127.0.0.1", server.port, nil)

    assert_raises(L::DeadlinePassed) { http.start }
    assert_predicate http.made, :closed?
  end

  def test_cutting_before_connecting_or_after_closing_does_nothing
    server = peer(Peer.new { |socket| socket.write("HTTP/1.1 204 No Content\r\n\r\n") })
    http = plain(server.port)

    assert_nil http.cut!
    http.start
    http.instance_variable_get(:@socket).close

    assert_nil http.cut!
  end

  def test_a_watchdog_without_a_deadline_never_fires
    watchdog = L::Watchdog.new(Object.new, nil, CLOCK)
    watchdog.stop
    watchdog.stop

    refute_predicate watchdog, :fired?
  end
end
