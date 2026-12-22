# frozen_string_literal: true

# Rizzbase for Ruby. Simple version.
#
# One encrypted .rizz file on your device. No server, no account.
# Format V1: Brainrot text encoding of an AES 256 GCM envelope,
# PBKDF2 HMAC SHA256 with 600,000 iterations, exactly as the Go engine.
# Pure Ruby on the standard library OpenSSL. No engine binary to install.
#
#   require "rizzbase"
#
#   db = Rizzbase.create("notes.rizz", passphrase: "a strong passphrase", name: "Notes")
#   lobby = db.create_lobby("general")
#   db.insert(lobby, "welcome", { "message" => "hello" })
#   db.save
#
#   db = Rizzbase.open("notes.rizz", passphrase: "a strong passphrase")
#   p db.get(lobby, "welcome").data
#   p db.list(lobby)

require "json"
require "openssl"
require "securerandom"
require "time"

require_relative "rizzbase/version"

module Rizzbase
  class Error < StandardError; end
  class InvalidArgument < Error; end
  class NotFound < Error; end
  class AlreadyExists < Error; end
  class AuthenticationFailed < Error; end
  class InvalidFormat < Error; end
  class UnsupportedSync < Error; end

  WORDS = %w[
    rizz skibidi gyatt sigma ohio aura delulu bussin yeet sus
    based slay drip mewing goated bet
  ].freeze
  HEADER_SIZE = 36
  ITERATIONS = 600_000
  MAX_FILE_SIZE = 64 << 20
  PROJECT_FIELDS = %w[version projectId name createdAt lobbies events sync].freeze

  # A document returned by get and list. data is any JSON value.
  Document = Struct.new(:id, :data)

  # A named collection. yaps holds the documents by id.
  Lobby = Struct.new(:id, :name, :created_at, :yaps)

  class << self
    # Create a new project file. Fails if the file already exists.
    def create(path, passphrase:, name:)
      check_path_pass(path, passphrase)
      raise InvalidArgument, "invalid project name" if name.to_s.strip.empty? || name.to_s.length > 256
      raise AlreadyExists, path.to_s if File.exist?(path)

      db = new(path, passphrase, {
                 "version" => 1,
                 "name" => name.to_s,
                 "createdAt" => Time.now.utc.iso8601,
                 "lobbies" => {}
               })
      db.save(create_only: true)
      db
    end

    # Open an existing project file.
    def open(path, passphrase:)
      check_path_pass(path, passphrase)
      raise NotFound, "file not found: #{path}" unless File.file?(path)
      # Bounded read, a size checked before reading can race a growing file.
      text = File.open(path, "rb") { |f| f.read(MAX_FILE_SIZE + 1) } || ""
      raise InvalidFormat, "file exceeds 64 MiB limit" if text.bytesize > MAX_FILE_SIZE

      envelope = decode_brainrot(text)
      plaintext = open_envelope(envelope, passphrase)
      project = parse_project(plaintext)
      new(path, passphrase, project)
    end

    private

    def check_path_pass(path, passphrase)
      raise InvalidArgument, "project path must end in .rizz" unless path.to_s.end_with?(".rizz")
      raise InvalidArgument, "passphrase must not be empty" if passphrase.to_s.empty?
    end

    def parse_project(plaintext)
      project = JSON.parse(plaintext)
      raise InvalidFormat, "project document is not an object" unless project.is_a?(Hash)

      project.each_key do |key|
        raise InvalidFormat, "unknown field #{key}" unless PROJECT_FIELDS.include?(key)
      end
      unless project["sync"].nil?
        raise UnsupportedSync, "project contains a sync extension, which this simple SDK does not support"
      end
      raise InvalidFormat, "unsupported project version" unless project["version"] == 1

      raise InvalidFormat, "project name must be a string" unless project["name"].is_a?(String)
      raise InvalidFormat, "project createdAt must be a string" unless project["createdAt"].is_a?(String)
      project["lobbies"] ||= {}
      raise InvalidFormat, "lobbies must be an object" unless project["lobbies"].is_a?(Hash)
      project["lobbies"].each do |lid, lobby|
        raise InvalidFormat, "lobby must be an object" unless lobby.is_a?(Hash)
        lobby.each_key do |k|
          raise InvalidFormat, "unknown lobby field #{k}" unless %w[id name createdAt yaps].include?(k)
        end
        raise InvalidFormat, "lobby id mismatch" unless lobby["id"] == lid
        raise InvalidFormat, "lobby name must be a string" unless lobby["name"].is_a?(String)
        raise InvalidFormat, "lobby createdAt must be a string" unless lobby["createdAt"].is_a?(String)
        lobby["yaps"] ||= {}
        raise InvalidFormat, "lobby yaps must be an object" unless lobby["yaps"].is_a?(Hash)
      end
      project
    rescue JSON::ParserError => e
      raise InvalidFormat, "project document is not valid JSON: #{e.message}"
    end

    def encode_brainrot(data)
      words = data.each_byte.flat_map { |b| [WORDS[b >> 4], WORDS[b & 0x0f]] }
      "#{words.join(' ')}\n"
    end

    def decode_brainrot(text)
      tokens = text.split
      raise InvalidFormat, "expected pairs of words" if tokens.length.odd?

      bytes = tokens.each_slice(2).with_index.map do |(hi_word, lo_word), i|
        hi = WORDS.index(hi_word)
        lo = WORDS.index(lo_word)
        raise InvalidFormat, "invalid word at token #{i * 2}" if hi.nil?
        raise InvalidFormat, "invalid word at token #{i * 2 + 1}" if lo.nil?

        (hi << 4) | lo
      end
      bytes.pack("C*")
    end

    def derive_key(passphrase, salt)
      OpenSSL::PKCS5.pbkdf2_hmac(passphrase, salt, ITERATIONS, 32, OpenSSL::Digest.new("SHA256"))
    end

    def seal(plaintext, passphrase)
      seal_with(plaintext, passphrase, SecureRandom.random_bytes(16), SecureRandom.random_bytes(12))
    end

    def seal_with(plaintext, passphrase, salt, nonce)
      header = "RIZZ".b + [1, 1, 0, 0].pack("C*") + salt + nonce
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.encrypt
      cipher.key = derive_key(passphrase, salt)
      cipher.iv = nonce
      cipher.auth_data = header
      ciphertext = cipher.update(plaintext) + cipher.final
      header + ciphertext + cipher.auth_tag(16)
    end

    def open_envelope(envelope, passphrase)
      raise InvalidFormat, "file is truncated" if envelope.bytesize < HEADER_SIZE + 16
      raise InvalidFormat, "missing RIZZ header" unless envelope[0, 4] == "RIZZ"
      raise InvalidFormat, "unsupported format version #{envelope.getbyte(4)}" unless envelope.getbyte(4) == 1
      raise InvalidFormat, "unsupported key derivation #{envelope.getbyte(5)}" unless envelope.getbyte(5) == 1
      unless envelope.getbyte(6).zero? && envelope.getbyte(7).zero?
        raise InvalidFormat, "reserved bytes are not zero"
      end

      header = envelope[0, HEADER_SIZE]
      salt = header[8, 16]
      nonce = header[24, 12]
      body = envelope[HEADER_SIZE..]
      ciphertext = body[0...-16]
      tag = body[-16..]

      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.decrypt
      cipher.key = derive_key(passphrase, salt)
      cipher.iv = nonce
      cipher.auth_tag = tag
      cipher.auth_data = header
      cipher.update(ciphertext) + cipher.final
    rescue OpenSSL::Cipher::CipherError
      raise AuthenticationFailed, "authentication failed: wrong passphrase or damaged file"
    end
  end

  # One open project file. Changes live in memory until you call save.
  class Database
    def initialize(path, passphrase, project)
      @path = path.to_s
      @passphrase = passphrase
      @project = project
    end

    def project_name
      @project["name"]
    end

    # Write the project back to disk. Atomic through a temporary file.
    def save(create_only: false)
      plaintext = JSON.generate(@project)
      envelope = Rizzbase.send(:seal, plaintext, @passphrase)
      text = Rizzbase.send(:encode_brainrot, envelope)
      raise InvalidFormat, "file exceeds 64 MiB limit" if text.bytesize > MAX_FILE_SIZE

      tmp = "#{@path}.tmp.#{SecureRandom.hex(8)}"
      begin
        File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
          f.write(text)
          f.fsync
        end
        File.chmod(0o600, tmp)
        if create_only
          begin
            File.link(tmp, @path)
          rescue Errno::EEXIST
            raise AlreadyExists, @path
          end
          File.delete(tmp)
        else
          File.rename(tmp, @path)
        end
        begin
          dir = File.open(File.dirname(@path))
          dir.fsync
          dir.close
        rescue SystemCallError, IOError
          nil
        end
      ensure
        File.delete(tmp) if File.exist?(tmp)
      end
      self
    end

    # Create a lobby, a named collection. Returns its id.
    def create_lobby(name)
      raise InvalidArgument, "invalid lobby name" if name.to_s.strip.empty? || name.to_s.length > 256

      id = SecureRandom.hex(8)
      id = SecureRandom.hex(8) while @project["lobbies"].key?(id)
      @project["lobbies"][id] = {
        "id" => id,
        "name" => name.to_s,
        "createdAt" => Time.now.utc.iso8601,
        "yaps" => {}
      }
      id
    end

    def list_lobbies
      @project["lobbies"].values.map { |l| to_lobby(l) }
    end

    def delete_lobby(lobby_id)
      lobby_id = lobby_id.to_s
      raise NotFound, "lobby #{lobby_id}" unless @project["lobbies"].delete(lobby_id)

      self
    end

    # Insert a document. Fails if the id already exists in the lobby.
    def insert(lobby_id, id, data)
      id = id.to_s
      check_id(id)
      lobby = fetch_lobby(lobby_id)
      raise AlreadyExists, "document #{id}" if lobby["yaps"].key?(id)

      lobby["yaps"][id] = json_copy(data)
      self
    end

    # Insert or replace a document.
    def put(lobby_id, id, data)
      id = id.to_s
      check_id(id)
      fetch_lobby(lobby_id)["yaps"][id] = json_copy(data)
      self
    end

    def get(lobby_id, id)
      id = id.to_s
      yaps = fetch_lobby(lobby_id)["yaps"]
      raise NotFound, "document #{id}" unless yaps.key?(id)

      Document.new(id, json_copy(yaps[id]))
    end

    # List every document in a lobby, ordered by id.
    def list(lobby_id)
      fetch_lobby(lobby_id)["yaps"].sort_by { |id, _| id }
                                    .map { |id, data| Document.new(id, json_copy(data)) }
    end

    def delete(lobby_id, id)
      id = id.to_s
      yaps = fetch_lobby(lobby_id)["yaps"]
      raise NotFound, "document #{id}" unless yaps.key?(id)

      yaps.delete(id)
      self
    end

    private

    def to_lobby(raw)
      Lobby.new(raw["id"], raw["name"], raw["createdAt"], json_copy(raw["yaps"] || {}))
    end

    def fetch_lobby(lobby_id)
      lobby = @project["lobbies"][lobby_id.to_s]
      raise NotFound, "lobby #{lobby_id}" unless lobby

      lobby["yaps"] ||= {}
      lobby
    end

    def check_id(id)
      raise InvalidArgument, "invalid document id" if id.to_s.strip.empty? || id.to_s.length > 128
    end

    # Store and return plain JSON values only. Symbol keys become strings,
    # and callers cannot mutate stored data through a returned object.
    def json_copy(data)
      JSON.parse(JSON.generate(data))
    rescue JSON::JSONError, TypeError => e
      raise InvalidArgument, "document data must be a JSON value: #{e.message}"
    end
  end

  # Rizzbase.create and Rizzbase.open return a Database. This keeps the
  # public entry point short while the class stays namespaced.
  def self.new(path, passphrase, project)
    Database.new(path, passphrase, project)
  end
  private_class_method :new
end
