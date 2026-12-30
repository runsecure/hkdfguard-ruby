# frozen_string_literal: true

require "net/http"
require "socket"

module HkdfGuard
  module Cache
    # Net::HTTP with what it leaves unbounded bounded, for every HkdfGuard client of a secret store
    # (HttpsReader, and the HashiCorp Vault transport):
    #
    # - The response head: while head_budget is set, the status line and headers together may take at
    #   most that many bytes (LineLimit).
    # - Every line after it - a chunk-size line, a trailer - at most MAX_LINE_BYTES, for the life of the
    #   connection: Net::HTTP buffers a line with no LF whole, and no body limit sees it.
    # - The whole exchange, connecting included: Watchdog cuts it at a deadline, however slowly the
    #   answer trickles in (Net::HTTP's read timeout is per read).
    class LimitedHttp < Net::HTTP
      # The most bytes the status line and headers may take; Net::HTTP sets no limit of its own.
      MAX_HEAD_BYTES = 64 * 1024
      # The most bytes any later line may take.
      MAX_LINE_BYTES = 64 * 1024

      # Raised into a thread still connecting when its deadline passes: Net::HTTP reads a proxy's reply
      # to CONNECT through a socket of its own, before the connection's socket exists to be cut.
      class DeadlinePassed < Timeout::Error; end

      # Limits the lines the connection reads (see LimitedHttp). Each head line read is taken off
      # head_budget; while a line is read, the buffer may never hold more than is left of the budget,
      # or than MAX_LINE_BYTES once the head is read.
      module LineLimit
        attr_accessor :head_budget

        def readuntil(terminator, ignore_eof = false) # rubocop:disable Style/OptionalBooleanParameter -- Net's signature
          @reading_line = true
          line = super
          @head_budget -= line.bytesize if @head_budget
          line
        ensure
          @reading_line = false
        end

        private

        def rbuf_fill
          super
          if @head_budget
            return unless rbuf_size > @head_budget

            raise Net::HTTPBadResponse,
                  "the response's status line and headers are longer than #{MAX_HEAD_BYTES} bytes"
          end
          return unless @reading_line && rbuf_size > MAX_LINE_BYTES

          raise Net::HTTPBadResponse, "a line of the response is longer than #{MAX_LINE_BYTES} bytes"
        end
      end

      def initialize(...)
        super
        @cut_lock = Mutex.new
        @connecting = nil
      end

      # Limits the next response head to bytes; nil once the head has been read.
      def head_budget=(bytes)
        @socket.head_budget = bytes
      end

      # Ends the exchange now, from another thread: a thread still connecting gets DeadlinePassed;
      # once connected, the connection is shut down, so a read or write blocked on it returns at once
      # (it isn't closed under the reader).
      def cut!
        @cut_lock.synchronize do
          next @connecting.raise(DeadlinePassed, "the time ran out while connecting") if @connecting

          io = @socket&.io
          io&.to_io&.shutdown(Socket::SHUT_RDWR)
        end
      rescue IOError, SystemCallError
        nil
      end

      private

      # Connects with DeadlinePassed let in only while Net::HTTP connects: one raised as connecting
      # ends is held to the end of this method, and handled here, so it never lands in the exchange.
      def connect
        Thread.handle_interrupt(DeadlinePassed => :never) do
          @cut_lock.synchronize { @connecting = Thread.current }
          Thread.handle_interrupt(DeadlinePassed => :immediate) { super }
        ensure
          @cut_lock.synchronize { @connecting = nil }
        end
      rescue DeadlinePassed
        @socket&.close
        raise
      end

      def on_connect
        super
        @socket.extend(LineLimit)
      end

      # Cuts http's connection (LimitedHttp#cut!) when deadline (on clock) passes, unless stopped
      # first. Without a deadline it never fires.
      class Watchdog
        def initialize(http, deadline, clock)
          @lock = Mutex.new
          @stopped = ConditionVariable.new
          @state = :watching
          @thread = deadline && Thread.new { http.cut! if expired?(deadline, clock) }
        end

        def fired? = @lock.synchronize { @state == :fired }

        # Stops watching: after this, it has either fired already or never will. Called again, does
        # nothing.
        def stop
          @lock.synchronize do
            @state = :stopped if @state == :watching
            @stopped.signal
          end
          @thread&.join
        end

        private

        # Waits until deadline or stop; true, having marked itself fired, if deadline came first.
        def expired?(deadline, clock)
          @lock.synchronize do
            until @state == :stopped || (left = deadline - clock.call) <= 0
              @stopped.wait(@lock, left)
            end
            return false if @state == :stopped

            @state = :fired
            true
          end
        end
      end
    end
  end
end
