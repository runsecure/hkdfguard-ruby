# frozen_string_literal: true

require "socket"
require "openssl"
require "json"

module HkdfGuardTest
  # A Vault stand-in on a loopback port: answers each request with what the handler registered for
  # its method and path returns, recording every request as it arrived. Plain http, or https with an
  # SSLContext. A handler returns [status, headers, body], or a Symbol: :close (hang up without an
  # answer) or :hang (never answer).
  class FakeVault
    Request = Struct.new(:verb, :target, :headers, :body, :head, keyword_init: true) do
      def path = target.split("?", 2).first
      def query = target.split("?", 2)[1]
      def [](name) = headers[name.downcase]
    end

    REASONS = { 200 => "OK", 204 => "No Content", 301 => "Moved Permanently", 302 => "Found",
                307 => "Temporary Redirect", 308 => "Permanent Redirect", 400 => "Bad Request", 403 => "Forbidden",
                404 => "Not Found", 412 => "Precondition Failed", 429 => "Too Many Requests",
                500 => "Internal Server Error", 501 => "Not Implemented", 503 => "Service Unavailable" }.freeze

    attr_reader :requests, :port

    def initialize(ssl_context: nil, host: "127.0.0.1")
      @server = TCPServer.new(host, 0)
      @port = @server.addr[1]
      @ssl_context = ssl_context
      @host = host
      @handlers = {}
      @requests = Queue.new
      @recorded = []
      @lock = Mutex.new
      @clients = []
      @thread = Thread.new { serve }
    end

    # The address to give a client: scheme://host:port.
    def address(host = @host)
      "#{@ssl_context ? 'https' : 'http'}://#{host.include?(':') ? "[#{host}]" : host}:#{port}"
    end

    # Registers handler for method and path (exact, without the query); a block taking the Request.
    def on(method, path, &handler)
      @lock.synchronize { @handlers[[method, path]] = handler }
      self
    end

    # Answers with the JSON of value and status.
    def json(method, path, value, status: 200, headers: {})
      on(method, path) { [status, { "Content-Type" => "application/json" }.merge(headers), JSON.generate(value)] }
    end

    # Every request received so far.
    def received
      @lock.synchronize { @recorded.dup }
    end

    def close
      @server.close
      @thread.join(2)
      @lock.synchronize { @clients.each { |client| client.close rescue nil } } # rubocop:disable Style/RescueModifier
    end

    # An SSLContext serving issued (a Certificates::Issued), requiring a client certificate the
    # client_ca issued when given.
    def self.ssl_context(issued, client_ca: nil)
      context = OpenSSL::SSL::SSLContext.new
      context.cert = issued.certificate
      context.key = issued.key
      if client_ca
        store = OpenSSL::X509::Store.new
        store.add_cert(client_ca.certificate)
        context.cert_store = store
        context.verify_mode = OpenSSL::SSL::VERIFY_PEER | OpenSSL::SSL::VERIFY_FAIL_IF_NO_PEER_CERT
      end
      context
    end

    private

    def serve
      loop do
        client = @server.accept
        @lock.synchronize { @clients << client }
        Thread.new(client) { |socket| handle(socket) }
      end
    rescue IOError, Errno::EBADF
      nil
    end

    def handle(socket)
      socket = upgrade(socket) if @ssl_context
      return if socket.nil?

      request = read_request(socket)
      return if request.nil?

      @lock.synchronize { @recorded << request }
      handler = @lock.synchronize { @handlers[[request.verb, request.path]] }
      answer = handler ? handler.call(request) : [404, { "Content-Type" => "application/json" }, '{"errors":[]}']
      respond(socket, answer)
    rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
      nil
    ensure
      socket&.close rescue nil # rubocop:disable Style/RescueModifier
    end

    def upgrade(socket)
      ssl = OpenSSL::SSL::SSLSocket.new(socket, @ssl_context)
      ssl.sync_close = true
      ssl.accept
      ssl
    rescue OpenSSL::SSL::SSLError, IOError, SystemCallError
      socket.close
      nil
    end

    def read_request(socket)
      head = +""
      while (line = socket.gets("\r\n"))
        head << line
        break if line == "\r\n"
      end
      return nil if head.empty?

      lines = head.split("\r\n")
      method, target, = lines.shift.split
      headers = lines.to_h do |line|
        name, value = line.split(":", 2)
        [name.downcase, value.strip]
      end
      length = headers["content-length"].to_i
      body = length.positive? ? socket.read(length) : nil
      Request.new(verb: method, target: target, headers: headers, body: body, head: head)
    end

    def respond(socket, answer)
      case answer
      when :close then nil
      when :hang then sleep
      when Proc then answer.call(socket)
      else
        status, headers, body = answer
        body = body.to_s
        out = "HTTP/1.1 #{status} #{REASONS.fetch(status, 'Unknown')}\r\n"
        headers.each { |name, value| out << "#{name}: #{value}\r\n" }
        out << "Content-Length: #{body.bytesize}\r\n" unless headers.key?("Transfer-Encoding")
        out << "Connection: close\r\n\r\n" << body
        socket.write(out)
      end
    end
  end
end
