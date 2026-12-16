# frozen_string_literal: true

require_relative "lib/rizzbase/version"

Gem::Specification.new do |spec|
  spec.name = "rizzbase"
  spec.version = Rizzbase::VERSION
  spec.authors = ["Paul Adamu"]
  spec.summary = "Simple local encrypted document database for Ruby. One .rizz file, AES 256 GCM, no server."
  spec.description = "Rizzbase for Ruby. Create or open one encrypted .rizz file on your device, " \
                     "store JSON documents in named lobbies, and save. No server, no account, " \
                     "no engine binary to install. Pure Ruby on the standard library OpenSSL."
  spec.homepage = "https://rizzbase.tech"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata = {
    "homepage_uri" => "https://rizzbase.tech",
    "source_code_uri" => "https://github.com/Rizzbase/ruby",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir["lib/**/*.rb", "README.md", "LICENSE", "examples/**/*.rb"]
  spec.require_paths = ["lib"]
end
