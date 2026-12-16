# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require_relative "../lib/rizzbase"

class TestRizzbase < Minitest::Test
  PASSPHRASE = "a strong passphrase"

  def with_path
    Dir.mktmpdir do |dir|
      yield File.join(dir, "notes.rizz")
    end
  end

  def test_brainrot_round_trip
    data = (0..255).to_a.pack("C*")
    encoded = Rizzbase.send(:encode_brainrot, data)
    assert_equal data, Rizzbase.send(:decode_brainrot, encoded)
  end

  def test_format_vector
    # conformance/format-v1.json from the main repo. Same vector the
    # Rust SDK test covers, byte exact.
    plaintext = '{"version":1,"name":"Format vector","createdAt":"2025-01-02T03:04:05Z","lobbies":{}}'
    salt = (0..15).to_a.pack("C*")
    nonce = (16..27).to_a.pack("C*")
    envelope = Rizzbase.send(:seal_with, plaintext, "format-conformance-only", salt, nonce)
    expected = "52495a5a01010000000102030405060708090a0b0c0d0e0f101112131415161718191a1b" \
               "e386cd7e89c42923bf7145dd602c6d45f4543919e95a142a2ba12a88ba2aa0cf74977e1" \
               "cd3b78decbcede9b0d8f84b62fcbdbfb4270ac015086bcb7cc18c85e98f03434ff7fef3" \
               "e27f390cdba17fb3626c92ccdf8111943ad683ad99b1fe14822db9345d"
    assert_equal expected, envelope.unpack1("H*")
    assert_equal plaintext, Rizzbase.send(:open_envelope, envelope, "format-conformance-only")
  end

  def test_create_insert_save_reopen
    with_path do |path|
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.insert(lobby, "welcome", { "message" => "hello" })
      db.insert(lobby, "count", 3)
      db.save

      reopened = Rizzbase.open(path, passphrase: PASSPHRASE)
      assert_equal "Notes", reopened.project_name
      lobbies = reopened.list_lobbies
      assert_equal 1, lobbies.length
      assert_equal "general", lobbies.first.name
      assert_equal({ "message" => "hello" }, reopened.get(lobby, "welcome").data)
      assert_equal %w[count welcome], reopened.list(lobby).map(&:id)
    end
  end

  def test_put_replaces_and_delete_removes
    with_path do |path|
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.put(lobby, "a", { "v" => 1 })
      db.put(lobby, "a", { "v" => 2 })
      assert_equal({ "v" => 2 }, db.get(lobby, "a").data)
      db.delete(lobby, "a")
      assert_raises(Rizzbase::NotFound) { db.get(lobby, "a") }
      db.delete_lobby(lobby)
      assert_empty db.list_lobbies
    end
  end

  def test_duplicate_insert_rejected
    with_path do |path|
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.insert(lobby, "welcome", { "message" => "hello" })
      assert_raises(Rizzbase::AlreadyExists) { db.insert(lobby, "welcome", {}) }
    end
  end

  def test_wrong_passphrase_rejected
    with_path do |path|
      Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      assert_raises(Rizzbase::AuthenticationFailed) do
        Rizzbase.open(path, passphrase: "wrong passphrase")
      end
    end
  end

  def test_tamper_detected
    with_path do |path|
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.insert(lobby, "welcome", { "message" => "hello" })
      db.save

      words = File.read(path).split
      words[-1] = words[-1] == "rizz" ? "bet" : "rizz"
      File.write(path, "#{words.join(' ')}\n")
      assert_raises(Rizzbase::AuthenticationFailed) do
        Rizzbase.open(path, passphrase: PASSPHRASE)
      end
    end
  end

  def test_validation
    with_path do |path|
      assert_raises(Rizzbase::InvalidArgument) do
        Rizzbase.create(path.sub(".rizz", ".txt"), passphrase: PASSPHRASE, name: "Notes")
      end
      assert_raises(Rizzbase::InvalidArgument) do
        Rizzbase.create(path, passphrase: "", name: "Notes")
      end
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      assert_raises(Rizzbase::AlreadyExists) do
        Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      end
      lobby = db.create_lobby("general")
      assert_raises(Rizzbase::InvalidArgument) { db.insert(lobby, "", {}) }
      assert_raises(Rizzbase::NotFound) { db.get("missing", "welcome") }
      assert_raises(Rizzbase::NotFound) { db.get(lobby, "missing") }
    end
  end

  def test_returned_data_is_a_copy
    with_path do |path|
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.insert(lobby, "welcome", { "message" => "hello" })
      db.get(lobby, "welcome").data["message"] = "changed"
      assert_equal "hello", db.get(lobby, "welcome").data["message"]
    end
  end
  def test_missing_file_symbol_ids_and_ordering
    with_path do |path|
      assert_raises(Rizzbase::NotFound) { Rizzbase.open(path, passphrase: PASSPHRASE) }
      db = Rizzbase.create(path, passphrase: PASSPHRASE, name: "Notes")
      lobby = db.create_lobby("general")
      db.insert(lobby, :welcome, { "message" => "hello" })
      db.insert(lobby, "aaa", { "blob" => "x" * 200_000 })
      assert_equal({ "message" => "hello" }, db.get(lobby, "welcome").data)
      assert_equal({ "message" => "hello" }, db.get(lobby, :welcome).data)
      assert_equal %w[aaa welcome], db.list(lobby).map(&:id)
      db.save
      reopened = Rizzbase.open(path, passphrase: PASSPHRASE)
      assert_equal 200_000, reopened.get(lobby, "aaa").data["blob"].length
      assert_raises(Rizzbase::AlreadyExists) { db.insert(lobby, "welcome", {}) }
      db.delete(lobby, :welcome)
      assert_raises(Rizzbase::NotFound) { db.get(lobby, "welcome") }
    end
  end

  def test_malformed_project_rejected_cleanly
    bad = [
      { "version" => 1, "name" => 5, "createdAt" => "x", "lobbies" => {} },
      { "version" => 1, "name" => "x", "createdAt" => "x", "lobbies" => [] },
      { "version" => 1, "name" => "x", "createdAt" => "x",
        "lobbies" => { "a" => { "id" => "b", "name" => "n", "createdAt" => "x", "yaps" => {} } } },
      { "version" => 1, "name" => "x", "createdAt" => "x",
        "lobbies" => { "a" => { "id" => "a", "name" => "n", "createdAt" => "x", "yaps" => {}, "extra" => 1 } } }
    ]
    bad.each do |project|
      assert_raises(Rizzbase::InvalidFormat) do
        Rizzbase.send(:parse_project, JSON.generate(project))
      end
    end
  end
end
