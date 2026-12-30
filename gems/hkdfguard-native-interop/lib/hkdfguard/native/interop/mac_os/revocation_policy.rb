# frozen_string_literal: true

module HkdfGuard
  module Native
    module Interop
      module MacOs
        # Which results of a revocation-enforcing signature check refuse the library: only a definite
        # revocation. Any other failure of that check (no network, an OCSP responder down) is left to
        # the ordinary signature check, which has passed by then.
        module RevocationPolicy
          CERTIFICATE_REVOKED = -67_820
          NOTARIZATION_REVOKED = -66_992
          TRUST_POLICY_CERTIFICATE_REVOKED = -2_147_409_652

          module_function

          def refuses?(status)
            [CERTIFICATE_REVOKED, NOTARIZATION_REVOKED, TRUST_POLICY_CERTIFICATE_REVOKED].include?(status)
          end

          def verify(path, status)
            return unless refuses?(status)

            raise SecurityCheckError,
                  "'#{path}' is signed with a certificate, or notarized under a ticket, that has been revoked " \
                  "(OSStatus #{status}); refusing to load it. Install a current release."
          end
        end
      end
    end
  end
end
