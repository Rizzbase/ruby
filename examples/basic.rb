# frozen_string_literal: true

require_relative "../lib/rizzbase"
require "tmpdir"

path = File.join(Dir.tmpdir, "rizzbase-ruby-example-#{Process.pid}.rizz")
File.delete(path) if File.exist?(path)

db = Rizzbase.create(path, passphrase: "a strong passphrase", name: "Notes")
lobby = db.create_lobby("general")
db.insert(lobby, "welcome", { "message" => "hello" })
db.save

db = Rizzbase.open(path, passphrase: "a strong passphrase")
lobby = db.list_lobbies.first.id
p db.get(lobby, "welcome").data
p db.list(lobby).map { |doc| [doc.id, doc.data] }
