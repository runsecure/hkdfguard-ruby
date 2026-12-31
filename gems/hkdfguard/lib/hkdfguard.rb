# frozen_string_literal: true

require "hkdfguard/abstractions"
require "hkdfguard/diagnostics"
require "hkdfguard/crypto_provider/managed"
require "hkdfguard/data_encryption_key"
# Loads nothing native until first used: the library is found and verified then.
require "hkdfguard/native"
