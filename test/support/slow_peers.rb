# frozen_string_literal: true

require "socket"

module HkdfGuardTest
  # Plain-TCP peers that misbehave on purpose, for the HTTP limits (group 9 of the remediation plan).
  # Each accepts connections on 127.0.0.1 until closed, and answers each with its block.
  class SlowPeer
    attr_reader :port

    # Reads the request head, then calls answer with the socket.
    def initialize(&answer)
      @server = TCPServer.new("127.0.0.1", 0)
      @port = @server.addr[1]
      @threads = []
      @acceptor = Thread.new do
        loop do
          socket = @server.accept
          @threads << Thread.new(socket) { |client| serve(client, answer) }
        end
      rescue IOError, SystemCallError
        nil
      end
    end

    # A proxy that answers CONNECT with a status line, then one header every interval seconds,
    # forever: the reply to CONNECT never ends.
    def self.trickling_proxy(interval = 0.2)
      new do |socket|
        socket.write("HTTP/1.1 200 Connection established\r\n")
        loop do
          sleep interval
          socket.write("X-Slow: 1\r\n")
        end
      end
    end

    # A server that sends head (a String), then bytes of filler with no line break, in pieces.
    def self.endless_line(head, bytes)
      new do |socket|
        socket.write(head)
        (bytes / 4096).times { socket.write("f" * 4096) }
        sleep 5
      end
    end

    def close
      @server.close
      @acceptor.join
      @threads.each(&:kill).each(&:join)
    end

    private

    def serve(socket, answer)
      while (line = socket.gets)
        break if line == "\r\n"
      end
      answer.call(socket)
    rescue IOError, SystemCallError
      nil
    ensure
      socket.close
    end
  end
end
