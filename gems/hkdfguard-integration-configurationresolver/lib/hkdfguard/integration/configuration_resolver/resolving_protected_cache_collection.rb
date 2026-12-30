# frozen_string_literal: true

module HkdfGuard
  module Integration
    module ConfigurationResolver
      # ProtectedCacheCollection with templates (.NET ResolvingProtectedCacheCollection): aggregates
      # ProtectedReadOnlyCache sources, checked in the order added, and resolves a value holding
      # items - "Host=db;Password=${db-password}" - on its first lookup, from those same sources (then
      # any value providers added with #add_value_provider). The resolved value is encrypted under the
      # ring's current key, bound to its name as every ProtectedCacheBase entry is, and cached, so
      # later lookups only decrypt it. A value without items is answered by its source, unchanged.
      #
      # Only a template source's values are templates. A template's items may name any value in any
      # source, so whoever can write a template can read, through this application, every secret the
      # application can. #add_template_source registers a source whose values are resolved when they
      # hold items: the application's own configuration, written only by its deployment pipeline.
      # #add registers a source whose values are answered exactly as stored, items or not: a shared
      # secret store whose paths other parties can write. Both kinds answer names and supply a
      # template's items.
      #
      # In a template source, write a literal ${ with the token's escape sequence, as $${name} with
      # the default token: it reads as ${name} and nothing is looked up, whether or not the value also
      # has items. A plain source's value is returned verbatim, escape included.
      #
      # Items are resolved one level deep: an item whose value is itself a template inserts that
      # template's text unresolved. A template naming a value no source or provider has raises
      # ConfigurationKeyError on lookup, rather than reporting the name missing. One that resolves to
      # nothing is reported missing, as an empty value can't be cached.
      #
      # Resolved values are kept until invalidated. When a value a template uses changes - a
      # ProtectedCache#add_or_update, a rotated remote secret - call #invalidate for the template's
      # name, or #clear; the next lookup resolves it again. A resolution under way when either is
      # called doesn't cache its result. Which source holds a value without items is remembered too,
      # and forgotten the same way. Add every source and provider before the first lookup. When the
      # ring retires the key a resolved value is under, the next lookup resolves the template again.
      #
      # Names match exactly, so "conn" and "CONN" are kept apart, though most sources answer both with
      # one value: #invalidate forgets every spelling of a name that differs only in ASCII case, and at
      # most MAX_CACHED_SPELLINGS of them are kept, the oldest forgotten first.
      #
      # A source that raises fails the lookup, as in ProtectedCacheCollection: add local sources
      # before remote ones.
      class ResolvingProtectedCacheCollection
        include Abstractions::ProtectedReadOnlyCache

        # The default max_resolved_length: 1 MiB.
        DEFAULT_MAX_RESOLVED_LENGTH = 1 << 20

        # How many spellings of one name, differing only in ASCII case, are remembered at once; a new
        # one past that makes the oldest be looked up again.
        MAX_CACHED_SPELLINGS = 8

        Telemetry = Diagnostics::Telemetry::CACHE
        private_constant :Telemetry

        # The token that marks an item, and the most UTF-8 bytes a resolved value may hold.
        attr_reader :token, :max_resolved_length

        # key_ring: encrypts each resolved value under its current key, and decrypts it under the
        # version it recorded; owned by the caller. token: DefaultToken unless given.
        # max_resolved_length: a template resolving to more raises InvalidOperationError on lookup.
        def initialize(key_ring, token: DefaultToken.new, max_resolved_length: DEFAULT_MAX_RESOLVED_LENGTH)
          raise ArgumentError, "A token is required." unless token.is_a?(ConfigurationItemTokenBase)
          unless max_resolved_length.is_a?(Integer) && max_resolved_length >= 1
            raise ArgumentError, "max_resolved_length must be at least 1, not #{max_resolved_length}."
          end

          @resolved = ResolvedStore.new(key_ring)
          @token = token
          @max_resolved_length = max_resolved_length
          @escaped_start = token.escape_sequence && (token.escape_sequence + token.start_sequence).b.freeze
          @sources = [].freeze
          @template_sources = [].freeze
          @value_providers = [].freeze
          @plain = {}
          # The names remembered, resolved or plain, by the name in ASCII lower case, oldest first.
          @spellings = {}
          @gate = Mutex.new
          @generation = 0
        end

        # Registers source, checked after every source already added, for names and items alike. Its
        # values are never templates: one holding ${...} is answered exactly as stored, and nothing it
        # names is looked up. Returns self.
        def add(source)
          check_source(source)
          @gate.synchronize { @sources = (@sources + [source]).freeze }
          self
        end

        # Registers source as #add does, whose values are also templates: one holding items is
        # resolved on lookup, from every source (this one included) and then every value provider.
        # Add this way only a source written by parties trusted with every secret in the collection.
        # The same object added both ways is one source, and a template source. Returns self.
        def add_template_source(source)
          check_source(source)
          @gate.synchronize do
            @sources = (@sources + [source]).freeze
            @template_sources = (@template_sources + [source]).freeze
          end
          self
        end

        # Registers a value provider for the items in templates only, asked after every source and
        # every provider already added; its values are never answered by name. A provider that holds
        # its values as Strings is no place for secrets. Returns self.
        def add_value_provider(value_provider)
          raise ArgumentError, "A value provider is required." unless value_provider.respond_to?(:try_get_bytes)

          @gate.synchronize { @value_providers = (@value_providers + [value_provider]).freeze }
          self
        end

        # Forgets name's resolved value, or which source holds it - and those of every spelling of it
        # that differs only in ASCII case - so the next lookup reads it again. True when anything was
        # remembered for name in any spelling.
        def invalidate(name)
          raise ArgumentError, "A name is required." unless name.is_a?(String)

          @gate.synchronize do
            @generation += 1
            (@spellings.delete(name.downcase(:ascii)) || []).map { |spelling| forget(spelling) }.any?
          end
        end

        # Forgets every resolved value, and every source a value was found in.
        def clear
          @gate.synchronize do
            @generation += 1
            @resolved.clear
            @plain.clear
            @spellings.clear
          end
          nil
        end

        # The text for name as a UTF-8 String the caller should wipe, or nil. Raises
        # ConfigurationKeyError when it is a template naming a value nothing has, and
        # InvalidOperationError when it resolves to more than max_resolved_length bytes.
        def decrypt(name)
          buffer = decrypt_bytes(name)
          return nil if buffer.nil?

          begin
            Plaintext.buffer_to_text(buffer)
          ensure
            buffer.close
          end
        end

        # The bytes for name as a SecretBuffer the caller closes, or nil. Raises as #decrypt.
        def decrypt_bytes(name)
          Telemetry.in_span(Diagnostics::ActivityNames::Cache::DECRYPT) do |span|
            Telemetry.log_sensitive_operation(span, Diagnostics::ActivityNames::Cache::DECRYPT,
                                              Diagnostics::AttributeNames::NAME => name.to_s)
            key = store_key(name)
            loop do
              value = @resolved.decrypt_bytes(key)
              break value if value

              location, source = locate(name)
              break source&.decrypt_bytes(name) unless location == :resolved
            end
          end
        end

        # An upper bound on the bytes for name, or nil. Raises as #decrypt.
        def max_decrypted_length(name)
          key = store_key(name)
          loop do
            length = @resolved.max_decrypted_length(key)
            return length if length

            location, source = locate(name)
            return source&.max_decrypted_length(name) unless location == :resolved
          end
        end

        private

        def check_source(source)
          return if source.respond_to?(:decrypt_bytes) && source.respond_to?(:max_decrypted_length)

          raise ArgumentError, "A source must be a ProtectedReadOnlyCache."
        end

        # Finds name's value outside the resolved store, resolving and caching it on the way when it
        # is a template. Returns [:missing, nil], [:source, the source that answers] or [:resolved, nil]
        # (look in the resolved store again: if an invalidate kept the result out, it resolves again).
        def locate(name)
          sources, providers, generation, source = @gate.synchronize do
            [@sources, @value_providers, @generation, @plain[name]]
          end
          return [:source, source] if source

          source, = find_source(sources, name)
          return [:missing, nil] if source.nil?
          # A plain source's value is never a template: it isn't even read here, let alone parsed.
          return [remember(name, source, generation), source] unless @template_sources.any? { |t| t.equal?(source) }

          template, reader = read_template(source, name)
          return [remember(name, source, generation), source] if template.nil?

          begin
            bound = template.bytesize + reader.keys.sum { |key| find_source(sources, key)[1] }
            [resolve(name, template, reader, bound, generation, sources, providers), nil]
          ensure
            template.close
          end
        end

        # The first source holding name, as ProtectedCacheCollection finds it, with its bound.
        def find_source(sources, name)
          sources.each do |source|
            length = source.max_decrypted_length(name)
            return [source, length] if length
          end
          [nil, 0]
        end

        # name's value from source with a reader that has read its items - or nil, the value closed,
        # when it holds neither an item nor an escaped start sequence. A value whose only items are
        # escaped ($${name}) is still returned, so the resolver turns each into its literal text.
        def read_template(source, name)
          value = source.decrypt_bytes(name)
          return nil if value.nil?

          reader = ConfigurationItemReader.new(@token)
          template = !reader.read_keys(value).empty? || escaped_item?(value)
          template ? [value, reader] : nil
        ensure
          value.close unless value.nil? || template
        end

        def escaped_item?(value)
          @escaped_start && value.with_bytes { |bytes| !bytes.byteindex(@escaped_start).nil? }
        end

        def remember(name, source, generation)
          @gate.synchronize do
            if generation == @generation
              @plain[name] = source
              remembered(name)
            end
          end
          :source
        end

        # Drops what is remembered for name, in this spelling alone. The caller holds @gate.
        def forget(name)
          resolved = @resolved.remove(store_key(name))
          !@plain.delete(name).nil? || resolved
        end

        # Records that something was stored for name, forgetting the oldest of its spellings when that
        # makes more than MAX_CACHED_SPELLINGS: whoever chooses the names looked up could otherwise have
        # one value cached once for every way of writing its name. The caller holds @gate.
        def remembered(name)
          spellings = (@spellings[name.downcase(:ascii)] ||= [])
          return if spellings.include?(name)

          forget(spellings.shift) if spellings.size >= MAX_CACHED_SPELLINGS
          spellings << name.dup.freeze
        end

        # Resolves template and caches the result under name - unless invalidate or clear was called
        # since generation was read, when the result is dropped for the lookup to resolve again.
        def resolve(name, template, reader, bound, generation, sources, providers)
          resolver = ConfigurationItemResolver.new(@token, reader,
                                                   *sources.map { |source| ProtectedCacheValueProvider.new(source) },
                                                   *providers)
          # The sources' bounds cover their values; a value provider's can't be known up front, so a
          # value from one may need a larger buffer.
          capacity = bound.clamp(1, @max_resolved_length)
          loop do
            resolved = SecretBuffer.new(capacity)
            begin
              written = resolver.resolve(template, resolved)
              return :missing if written.zero?

              @gate.synchronize do
                if generation == @generation
                  @resolved.set(store_key(name), resolved.truncate(written))
                  remembered(name)
                end
              end
              return :resolved
            rescue DestinationTooSmallError
              if capacity >= @max_resolved_length
                raise InvalidOperationError,
                      "The value resolves to more than max_resolved_length (#{@max_resolved_length}) bytes."
              end

              capacity = [2 * capacity, @max_resolved_length].min
            ensure
              resolved.close
            end
          end
        end

        # name's key in the resolved store. The store matches names ignoring ASCII case, as every
        # ProtectedCacheBase does; this collection matches them exactly, as its sources may. So each
        # name is stored under a spelling with no upper-case ASCII - "!" becomes "!!", and an
        # upper-case letter "!" and its lower-case form - whose AAD no other name shares.
        def store_key(name)
          raise ArgumentError, "A name is required." unless name.is_a?(String)
          return name unless name.match?(/[!A-Z]/)

          name.gsub(/[!A-Z]/) { |c| c == "!" ? "!!" : "!#{c.downcase}" }
        end

        # The resolved values, encrypted and bound to their (store-key) names.
        class ResolvedStore < Abstractions::ProtectedCacheBase
          # Encrypts plaintext (wiped) under key, replacing any value there.
          def set(key, plaintext) = data_store(key, encrypt_entry(key, plaintext))

          def remove(key) = data_remove(key)

          def clear = data_entries.each { |key, entry| data_remove(key, entry) }

          protected

          # Not a cache of its own: the sources count their lookups, as with ProtectedCacheCollection.
          def record_decrypt(_result) = nil

          # A resolved value under a retired key is resolved again: dropping it makes the lookup a
          # miss here, and the collection then resolves the template. Removed only if it is still the
          # entry seen, so a value resolved meanwhile is kept.
          def try_evict_retired(name, entry)
            data_remove(name, entry)
            true
          end
        end
        private_constant :ResolvedStore
      end
    end
  end
end
