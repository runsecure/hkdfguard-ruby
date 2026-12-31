# frozen_string_literal: true

module HkdfGuard
  module Options
    module Certificate
      # A certificate as CertificateOptionsLoader gives it: the certificate, its private key (an
      # OpenSSL::PKey, or nil when none was required) and the chain that came with it, issuer first.
      # Marshal refuses it, as a dump would write the key out in the clear (Unmarshallable).
      class LoadedCertificate
        include Unmarshallable

        attr_reader :certificate, :private_key, :chain

        def initialize(certificate, private_key = nil, chain = [])
          @certificate = certificate
          @private_key = private_key
          @chain = chain.dup.freeze
          freeze
        end

        def private_key? = !@private_key.nil?

        # The subject, as .NET and Windows render it: "CN=api.example.com, O=Contoso".
        def subject = DistinguishedName.of(@certificate.subject).to_s

        # The SHA-1 thumbprint, as upper-case hex.
        def thumbprint = Thumbprints.of(@certificate)

        def not_before = @certificate.not_before
        def not_after = @certificate.not_after

        # Presents this certificate from context (an OpenSSL::SSL::SSLContext): sets its certificate,
        # key and chain. Returns context.
        def configure(context)
          raise InvalidOperationError, "The certificate '#{subject}' has no private key to present." unless private_key?

          context.cert = @certificate
          context.key = @private_key
          context.extra_chain_cert = @chain unless @chain.empty?
          context
        end

        def inspect = "#<#{self.class.name} #{subject} #{thumbprint}#{' with its key' if private_key?}>"
      end
    end
  end
end
