# frozen_string_literal: true

module HkdfGuard
  module Cache
    # How a RemoteSecretCache matches names, which must be how its secret store does.
    module SecretNameMatching
      # Names differing only in ASCII case are one secret (e.g. Azure Key Vault).
      IGNORE_ASCII_CASE = :ignore_ascii_case
      # Names are matched exactly; names differing in case are different secrets (e.g. AWS Secrets
      # Manager, Google Secret Manager). A name holding '!' is reported missing without a fetch: none
      # of those stores allow it, and it marks case in entry names (see RemoteSecretCache).
      EXACT = :exact
      ALL = [IGNORE_ASCII_CASE, EXACT].freeze
    end

    # The shared plumbing of a read-only cache over a remote secret store. Nothing is fetched up
    # front: the first lookup of a name that isn't cached yet calls #fetch for that one secret,
    # encrypts every value it hands over under the ring's current key, and caches the ciphertext;
    # every later lookup is served from the cache. A subclass supplies only #valid_name? and #fetch -
    # one call that reads one secret by name, never a listing.
    #
    # A name is a secret's name, optionally followed by KEY_SEPARATOR and a key: "app-config#api-key"
    # is the api-key key of the secret app-config, which #fetch hands over with
    # SecretValueSink#set_key_bytes (or, for a secret holding a JSON object,
    # SecretValueSink#set_bytes_with_json_keys), and "app-config" is the secret's whole value, or its
    # #default_key where the store has one. One fetch caches the whole value and every key it hands
    # over. A key is 1-MAX_KEY_LENGTH printable ASCII characters other than space, '!' and '#' (see
    # .valid_key?), and is matched exactly whatever the store's matching.
    #
    # A name whose secret #valid_name? rejects, or whose key isn't one, is reported missing without a
    # fetch, so a cache can sit in a ProtectedCacheCollection beside sources with other naming rules.
    # A name the fetch hands no value for, or an empty one, is reported missing (nil), and that is
    # remembered for miss_lifetime seconds (30 unless configured otherwise): lookups of it in that
    # time are answered missing without a fetch. At most MAX_REMEMBERED_MISSES misses are remembered
    # at once, so names a caller chooses can't grow memory without bound. An error from #fetch
    # propagates to the caller unchanged, and nothing that fetch handed over is cached. Concurrent
    # lookups of the same uncached secret (of any of its keys) share one fetch, and all see its
    # result or its error. A cached value is kept until the ring retires the key it was encrypted
    # under: a later fetch of the same secret adds keys that weren't cached yet, but never replaces
    # one that was.
    #
    # Key retirement: the first lookup that finds a value under a retired key drops every cached value
    # under a retired key and fetches that secret again; the other dropped secrets are fetched again
    # on their own next lookup.
    #
    # Encryption, name binding and key rotation are ProtectedCacheBase's. It matches names ignoring
    # ASCII case, so keys - and, under SecretNameMatching::EXACT, secret names - are stored there under
    # a case-escaped spelling: every upper-case ASCII letter becomes '!' and its lower-case form, so
    # "prod/Db" and "prod/db" are different entries, each bound to its own spelling.
    #
    # Telemetry: each fetch is a populate span on Telemetry::CACHE, and each lookup that decrypts a
    # decrypt span, both counted as "success", "not_found" or "error"; with sensitive logging on, the
    # secret's name (never a value) is logged once its fetch has returned.
    #
    # Unlike .NET there are no asynchronous lookups: a lookup that fetches blocks until it returns.
    class RemoteSecretCache
      include Abstractions::ProtectedReadOnlyCache

      KEY_SEPARATOR = "#"
      MAX_KEY_LENGTH = 256
      UPPER_CASE_MARKER = "!"
      # Seconds a missing name is remembered, unless configured otherwise.
      DEFAULT_MISS_LIFETIME = 30
      # The longest miss_lifetime accepted, in seconds: 1 hour.
      MAX_MISS_LIFETIME = 3600
      MAX_REMEMBERED_MISSES = 1024
      VALID_KEY = /\A[\x22\x24-\x7E]{1,#{MAX_KEY_LENGTH}}\z/

      Telemetry = Diagnostics::Telemetry::CACHE
      Names = Diagnostics::ActivityNames::Cache
      private_constant :VALID_KEY, :Telemetry, :Names

      # Whether key can follow KEY_SEPARATOR in a name: 1-MAX_KEY_LENGTH printable ASCII characters
      # other than space, '!' and '#'.
      def self.valid_key?(key)
        key.is_a?(String) && key.encoding.ascii_compatible? && key.valid_encoding? && VALID_KEY.match?(key)
      end

      # The case-escaped spelling of a name or key: each upper-case ASCII letter becomes '!' and its
      # lower-case form. "prod/Db" is "prod/!db"; "prod/db" stays as it is.
      def self.entry_name(secret_name) = secret_name.gsub(/[A-Z]/) { |letter| "#{UPPER_CASE_MARKER}#{letter.downcase}" }

      # The secret name .entry_name made entry_name from.
      def self.secret_name(entry_name) = entry_name.gsub(/!([a-z])/) { Regexp.last_match(1).upcase }

      attr_reader :miss_lifetime

      # key_ring: supplies the key every fetched secret is encrypted under; owned by the caller.
      # matching: a SecretNameMatching, how the store matches names. logger (optional): a debug entry
      # per fetched name with sensitive logging on, and an error entry per failed fetch or decryption.
      # miss_lifetime: seconds a missing name is remembered, from 0 (never) to MAX_MISS_LIFETIME.
      # clock: returns monotonic seconds; tests replace it.
      def initialize(key_ring, matching, logger: nil, miss_lifetime: DEFAULT_MISS_LIFETIME, clock: nil)
        raise ArgumentError, "key_ring is required." if key_ring.nil?
        raise ArgumentError, "matching must be a SecretNameMatching." unless SecretNameMatching::ALL.include?(matching)
        unless miss_lifetime.is_a?(Numeric) && miss_lifetime.between?(0, MAX_MISS_LIFETIME)
          raise ArgumentError, "miss_lifetime must be between zero and #{MAX_MISS_LIFETIME} seconds."
        end

        @matching = matching
        @logger = logger
        @miss_lifetime = miss_lifetime
        @store = Store.new(self, key_ring, logger, clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      end

      # The secret's text, as a UTF-8 String the caller should wipe, or nil when there is none.
      def decrypt(name)
        entry_name = entry_name_for(name)
        entry_name && @store.decrypt(entry_name)
      end

      # The secret's bytes, as a SecretBuffer the caller closes, or nil when there is none.
      def decrypt_bytes(name)
        entry_name = entry_name_for(name)
        entry_name && @store.decrypt_bytes(entry_name)
      end

      # An upper bound on the secret's bytes, or nil when there is none.
      def max_decrypted_length(name)
        entry_name = entry_name_for(name)
        entry_name && @store.max_decrypted_length(entry_name)
      end

      # How many missing names are remembered now, for tests.
      def remembered_miss_count = @store.remembered_miss_count

      # The class alone. A subclass holds the store's credential (a token, or what gets one), and the
      # cache holds secret names, which are logged only with sensitive logging on.
      def inspect = "#<#{self.class.name}>"
      alias to_s inspect

      protected

      # The key a name without one reads, for a store whose secrets are all sets of keys (HashiCorp
      # Vault's KV); nil when such a name reads the secret's whole value.
      def default_key = nil

      # Whether the store can hold a secret named name; a name it can't is never fetched.
      def valid_name?(_name) = raise(NotImplementedError, "#{self.class} must define valid_name?")

      # Reads the one secret named name and hands its current value, and any keys it holds, to sink,
      # or returns without doing so if it doesn't exist. Any other failure should raise. Called only
      # for a name #valid_name? accepts, and never while another fetch of the same secret is running.
      def fetch(_name, _sink) = raise(NotImplementedError, "#{self.class} must define fetch")

      private

      # The entry a name is stored under: its secret's entry name, then '#' and the case-escaped key,
      # if any; nil when the name can't be a secret's.
      def entry_name_for(name)
        raise ArgumentError, "name is required." unless name.is_a?(String)

        secret_name, separator, key = name.partition(KEY_SEPARATOR)
        key = default_key if separator.empty?
        return nil if (!key.nil? && !self.class.valid_key?(key)) || !valid_name?(secret_name) ||
                      (@matching == SecretNameMatching::EXACT && secret_name.include?(UPPER_CASE_MARKER))

        secret_entry_name = @matching == SecretNameMatching::EXACT ? self.class.entry_name(secret_name) : secret_name
        key.nil? ? secret_entry_name : "#{secret_entry_name}#{KEY_SEPARATOR}#{self.class.entry_name(key)}"
      end

      # Fetches the secret stored under secret_entry_name, caching everything handed over; false if
      # nothing was. Called by the store, one fetch per secret at a time.
      def populate(secret_entry_name)
        exact = @matching == SecretNameMatching::EXACT
        secret_name = exact ? self.class.secret_name(secret_entry_name) : secret_entry_name
        Telemetry.in_span(Names::POPULATE) do |span|
          Telemetry.log_sensitive_operation(span, Names::POPULATE, Diagnostics::AttributeNames::NAME => secret_name)
          sink = SecretValueSink.new(@store, secret_entry_name)
          begin
            fetch(secret_name, sink)
          ensure
            sink.close
          end
          # Only once the fetch has returned: an entry that says "completed" must not precede the outcome.
          if Telemetry.enable_sensitive_logging
            Diagnostics::Log.sensitive_operation_logged(@logger, Names::POPULATE, secret_name)
          end
          store_values(sink.values)
        rescue StandardError => e
          Diagnostics::Log.operation_failed(@logger, Names::POPULATE, e)
          Diagnostics::CacheMetrics.record(Names::POPULATE, Diagnostics::Results::ERROR)
          raise
        end
      end

      def store_values(values)
        if values.empty?
          Diagnostics::CacheMetrics.record(Names::POPULATE, Diagnostics::Results::NOT_FOUND)
          return false
        end

        # A fetch that began just after another finished may find values already stored; keep those.
        values.each { |entry_name, value| @store.add(entry_name, value) }
        Diagnostics::CacheMetrics.record(Names::POPULATE, Diagnostics::Results::SUCCESS)
        true
      end

      # One running fetch, which other lookups of the same secret wait for.
      class SharedFetch
        def initialize
          @lock = Mutex.new
          @done = ConditionVariable.new
          @finished = false
        end

        def finish(result = nil, error = nil)
          @lock.synchronize do
            @result = result
            @error = error
            @finished = true
            @done.broadcast
          end
        end

        def wait
          @lock.synchronize { @done.wait(@lock) until @finished }
          raise @error if @error

          @result
        end
      end
      private_constant :SharedFetch

      # The encrypted entries, misses and running fetches behind a RemoteSecretCache.
      class Store < Abstractions::ProtectedCacheBase
        def initialize(owner, key_ring, logger, clock)
          super(key_ring)
          @logger = logger
          @owner = owner
          @clock = clock
          @lock = Mutex.new
          # By folded secret entry name: one fetch per uncached secret, whichever name was asked for.
          @fetches = {}
          # Folded entry names a completed fetch found nothing for, with the clock time it completed.
          @misses = {}
        end

        def remembered_miss_count = @lock.synchronize { @misses.size }

        def encrypt(entry_name, plaintext) = encrypt_entry(entry_name, plaintext)

        def add(entry_name, value)
          data_add(entry_name, value)
          @lock.synchronize { @misses.delete(fold(entry_name)) }
        end

        protected

        def decrypt_failed(error) = Diagnostics::Log.operation_failed(@logger, Names::DECRYPT, error)

        # A value under a retired key can be fetched again. Every entry under a retired key is dropped,
        # not just this one: one fetch stores all of a secret's keys and never replaces a cached one,
        # so a sibling left behind would keep its dead value. Each entry is removed only if it is still
        # the one seen, so a value a fetch stored meanwhile is kept.
        def try_evict_retired(name, entry)
          data_remove(name, entry)
          data_entries.each do |cached_name, cached|
            data_remove(cached_name, cached) unless key_version_registered?(cached.key_version)
          end
          true
        end

        # Fetches the secret name belongs to, unless it was found missing within the lifetime.
        def try_populate(name)
          return false if remembered_missing?(name)

          populated = populate_shared(name)
          remember_if_missing(name)
          populated
        end

        private

        def fold(name) = name.upcase(:ascii)

        def remembered_missing?(name)
          @lock.synchronize do
            at = @misses[fold(name)]
            next false if at.nil?
            next true if @clock.call - at < @owner.miss_lifetime

            @misses.delete(fold(name))
            false
          end
        end

        # Called once a fetch completed without raising: if it left name without a value, remember that.
        def remember_if_missing(name)
          return if @owner.miss_lifetime.zero? || data_fetch(name)

          @lock.synchronize do
            now = @clock.call
            @misses.delete_if { |_, at| now - at >= @owner.miss_lifetime } if @misses.size >= MAX_REMEMBERED_MISSES
            # Full of live misses: this one is fetched again next time.
            @misses[fold(name)] = now if @misses.size < MAX_REMEMBERED_MISSES
          end
        end

        # Runs the secret's fetch, or waits for the one already running.
        def populate_shared(name)
          secret_entry_name = name.partition(KEY_SEPARATOR).first
          key = fold(secret_entry_name)
          fetch, mine = @lock.synchronize do
            running = @fetches[key]
            running ? [running, false] : [@fetches[key] = SharedFetch.new, true]
          end
          return fetch.wait unless mine

          run(fetch, key, secret_entry_name)
        end

        def run(fetch, key, secret_entry_name)
          finished = false
          populated = @owner.__send__(:populate, secret_entry_name)
          fetch.finish(populated)
          finished = true
          populated
        rescue Exception => e # rubocop:disable Lint/RescueException -- waiters must not hang on any exit
          fetch.finish(nil, e)
          finished = true
          raise
        ensure
          fetch.finish(false) unless finished
          # Only the fetch that added the entry removes it, and none is added while it's there.
          @lock.synchronize { @fetches.delete(key) }
        end
      end
      private_constant :Store
    end

    # Receives what RemoteSecretCache#fetch read, and encrypts each value at once, bound to its own
    # name within the secret being fetched: nothing else can be stored through it, and it refuses every
    # call once that fetch has returned. Set the secret's whole value at most once, and each key at most
    # once; an empty value counts as none. Plaintext is a String or a SecretBuffer, wiped as a side
    # effect (see Plaintext).
    class SecretValueSink
      # Every value set, by the entry name it was encrypted under.
      attr_reader :values

      def initialize(store, secret_entry_name)
        @store = store
        @secret_entry_name = secret_entry_name
        @values = {}
        @closed = false
      end

      # Encrypts plaintext as the secret's whole value.
      def set_bytes(plaintext) = set(@secret_entry_name, plaintext) # rubocop:disable Naming/AccessorMethodName

      # Encrypts text's UTF-8 bytes as the secret's whole value. text is wiped, as for set_bytes.
      alias set_text set_bytes

      # Encrypts plaintext as the value of one key the secret holds, looked up as "name#key". Raises
      # ArgumentError when key isn't one a name can hold (see RemoteSecretCache.valid_key?).
      def set_key_bytes(key, plaintext)
        unless RemoteSecretCache.valid_key?(key)
          Plaintext.wipe(plaintext)
          raise ArgumentError, "'#{key}' isn't a key: 1-#{RemoteSecretCache::MAX_KEY_LENGTH} printable ASCII " \
                               "characters other than space, '!' and '#'."
        end

        set("#{@secret_entry_name}#{RemoteSecretCache::KEY_SEPARATOR}#{RemoteSecretCache.entry_name(key)}", plaintext)
      end

      # Encrypts plaintext as the secret's whole value and, when it is a JSON object (such as an AWS
      # Secrets Manager key/value secret), each of its top-level members as a key: a string as its
      # UTF-8 bytes, a number, true or false as its JSON text. A member that is null, an object or an
      # array, or whose name isn't a key a name can hold, is left out. Anything that isn't a JSON
      # object is the whole value only. Raises InvalidDataError when the JSON object holds a member
      # name more than once.
      def set_bytes_with_json_keys(plaintext) # rubocop:disable Naming/AccessorMethodName
        Plaintext.consume(plaintext) do |bytes|
          SecretJsonKeys.try_set_keys(bytes, self)
          set_bytes(bytes)
        end
      ensure
        Plaintext.wipe(plaintext)
      end

      def close = @closed = true

      private

      def set(entry_name, plaintext)
        ensure_unset(entry_name)
        @values[entry_name] = @store.encrypt(entry_name, plaintext) unless Plaintext.bytesize(plaintext).zero?
      ensure
        Plaintext.wipe(plaintext)
      end

      def ensure_unset(entry_name)
        raise InvalidOperationError, "The fetch this value belongs to has already returned." if @closed
        raise InvalidOperationError, "A value has already been set for this secret or key." if @values.key?(entry_name)
      end
    end
  end
end
