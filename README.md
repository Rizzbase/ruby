# Rizzbase for Ruby

**Build without limits. Own what you build.**

The database that never phones home.

Your database. Your device. Your keys.

Simple Ruby SDK for Rizzbase. One encrypted `.rizz` file on your device.
No server. No account. No engine binary to install. Pure Ruby on the
standard library OpenSSL, so there are no runtime dependencies.

```ruby
# Gemfile
gem "rizzbase", "~> 0.1"
```

Or direct install:

```sh
gem install rizzbase
```

```ruby
require "rizzbase"

db = Rizzbase.create("notes.rizz", passphrase: "a strong passphrase", name: "Notes")
lobby = db.create_lobby("general")
db.insert(lobby, "welcome", { "message" => "hello" })
db.save

db = Rizzbase.open("notes.rizz", passphrase: "a strong passphrase")
lobby = db.list_lobbies.first.id
p db.get(lobby, "welcome").data
p db.list(lobby)
```

Run the example with `ruby examples/basic.rb`.

## API

- `Rizzbase.create(path, passphrase:, name:)` creates a new project file.
- `Rizzbase.open(path, passphrase:)` opens an existing project file.
- `db.create_lobby(name)` creates a named collection and returns its id.
- `db.list_lobbies` and `db.delete_lobby(id)`.
- `db.insert(lobby, id, data)` inserts a JSON document. It fails if the id exists.
- `db.put(lobby, id, data)` inserts or replaces a document.
- `db.get(lobby, id)`, `db.list(lobby)`, `db.delete(lobby, id)`.
- `db.save` writes the encrypted file back to disk.

Documents are any JSON value: objects, arrays, strings, numbers, booleans,
null. Symbol keys become strings when stored. Changes live in memory until
you call `save`.

Errors are under `Rizzbase`: `InvalidArgument`, `NotFound`,
`AlreadyExists`, `AuthenticationFailed`, `InvalidFormat`,
`UnsupportedSync`. All of them inherit from `Rizzbase::Error`.

## Format

This gem reads and writes the Rizzbase V1 file format directly.
Brainrot text encoding, AES 256 GCM, PBKDF2 HMAC SHA256 with 600,000
iterations, header as additional authenticated data. Files written here
open in the Go engine, Studio and the other SDKs, and the reverse holds
for V1 projects without a sync extension. The conformance vector from
the main repository is covered by a test in this gem.

## Honest limits

This is the simple version, on purpose.

- V1 format only. No V2 paged projects.
- No cloud, no sync, no realtime. A project with a sync extension is
  rejected instead of silently discarding sync data.
- No query builder. `list` returns every document in a lobby, ordered by id.
- Whole file in memory. Encoded file limit is 64 MiB.
- One process at a time. There is no file lock or multi writer safety.
  Do not open the same file from two processes and save from both.
- No passphrase recovery and no key rotation. Lose the passphrase, lose
  the data. Wrong passphrase and damaged file look the same, by design.
- Brainrot encoding adds no secrecy. The encryption is the protection.

Get the passphrase from your own secure input flow. Never hardcode it in
a shipped app, log it, or commit it.

## Development

```sh
ruby -Ilib -Itest test/test_rizzbase.rb
gem build rizzbase.gemspec
```

## License

MIT. Site: https://rizzbase.tech
 --- [Website](https://www.rizzbase.tech) · [SDKs](https://www.rizzbase.tech/sdks/) · [Tools](https://www.rizzbase.tech/tools/) · [Electron store guide](https://www.rizzbase.tech/electron-store/)
