# frozen_string_literal: true

module HkdfGuard
  module Integration
    module HashiCorpVault
      # An MFA method a login may be asked to satisfy.
      class VaultMfaMethodId < VaultModel
        field :type, :string
        field :id, :string
        field :uses_passcode, :boolean
      end

      # Any one of these MFA methods satisfies the constraint.
      class VaultMfaConstraintAny < VaultModel
        field :any, [VaultMfaMethodId]
      end

      # The MFA a login must still satisfy, by sys/mfa/validate.
      class VaultMfaRequirement < VaultModel
        field :mfa_request_id, :string
        field :mfa_constraints, { value: VaultMfaConstraintAny }
      end

      # What a login answered with. client_token is protected by the client's token protector as it is
      # read: a StaticVaultToken to hand to VaultClient#token= or a request's options.
      class VaultResponseAuth < VaultModel
        field :client_token, :token
        field :accessor, :string
        field :policies, [:string]
        field :token_policies, [:string]
        field :identity_policies, [:string]
        field :metadata, { value: :string }
        field :orphan, :boolean
        field :entity_id, :string
        field :lease_duration, :integer
        field :renewable, :boolean
        field :mfa_requirement, VaultMfaRequirement
      end

      # Where a wrapped response went: token (protected as it is read) unwraps it.
      class VaultResponseWrapInfo < VaultModel
        field :token, :token
        field :accessor, :string
        field :ttl, :integer
        field :creation_time, :time
        field :creation_path, :string
        field :wrapped_accessor, :string
      end

      # Vault's response envelope (vault-client-go's Response[T]): data is the endpoint's own answer -
      # a Hash for the generic methods, a model for the generated ones.
      class VaultResponse < VaultModel
        field :request_id, :string
        field :lease_id, :string
        field :lease_duration, :integer
        field :renewable, :boolean
        field :data, :any
        field :warnings, [:string]
        field :auth, VaultResponseAuth
        field :wrap_info, VaultResponseWrapInfo

        # The envelope in value, its data read as data_type (a VaultModel class; nil for the JSON as it is).
        def self.read(value, data_type = nil)
          response = from_json(value)
          response.data = data_type.from_json(response.data) if data_type && !response.data.nil?
          response
        end
      end
    end
  end
end
