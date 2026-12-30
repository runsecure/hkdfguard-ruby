# frozen_string_literal: true

module CertificateTest
  # The loader tests' files and options: a loader on this host's platform, and certificate options
  # over files the test writes.
  module LoaderFiles
    # On this host's platform by default: the files the tests write carry its paths.
    def loader(passwords: nil, platform: C.platform, store: nil, clock: -> { Time.now }, **)
      C::CertificateOptionsLoader.new(passwords: passwords, clock: clock, file_trust: me, platform: platform,
                                      store_reader: store, **)
    end

    def server = Certificates.server

    def pfx(password: "s3cret", issued: server, chain: [Certificates.ca.certificate])
      write("server.p12", Certificates.key_store(issued, password, chain))
    end

    def pfx_options(path, **file)
      C::CertificateOptions.new(file: C::CertificateFileOptions.new(path: path, password_secret_name: "pfx", **file))
    end

    def pem_options(key, password_secret_name: "pem", require_private_key: true, **)
      C::CertificateOptions.new(
        require_private_key: require_private_key, **,
        file: C::CertificateFileOptions.new(path: write("server.pem", server.pem + Certificates.ca.pem), format: "Pem",
                                            key_path: key && write("server.key", key),
                                            password_secret_name: password_secret_name,
                                            allow_unprotected_private_key: password_secret_name.nil?)
      )
    end
  end
end
