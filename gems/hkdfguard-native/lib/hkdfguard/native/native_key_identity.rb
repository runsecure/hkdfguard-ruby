# frozen_string_literal: true

module HkdfGuard
  module Native
    # What every message names: the service, and the key file, "native ephemeral key", or the
    # protected-secret file and its secret's name.
    NativeKeyIdentity = Data.define(:service_name, :key_file_path, :algorithm, :secret_name) do
      def initialize(service_name:, key_file_path:, algorithm:, secret_name: nil)
        super
      end

      # A protected-secret file (hkdfguard protect): it has no algorithm.
      def self.for_secret(service_name, path, secret_name)
        new(service_name: service_name, key_file_path: path, algorithm: nil, secret_name: secret_name)
      end

      def to_s
        if secret_name
          "Protected-secret file '#{key_file_path}' (secret '#{secret_name}') of service '#{service_name}'"
        elsif key_file_path.nil?
          "The native ephemeral key of service '#{service_name}'"
        else
          "Key file '#{key_file_path}' of service '#{service_name}'"
        end
      end
    end
  end
end
