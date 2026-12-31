# Changelog

Dates are the day the version was committed; this project tags on release and
the two are the same day. Every entry says what changed for somebody using it,
not what moved in the source.

## 0.2.5 - 2026-12-31

- `Guide.VerifyAsync` says whether the guide at https://aamio.at/llms.txt is the one AI SENSE AS signed. It needs no
  client, account, inbox, key or home. The three public keys are in the package. Two of them have to have signed the text,
  aamio.at and at least two more domains have to name the same keys in DNS, and Verifyum's signed record has to show when
  it was signed. `all: true` takes the three files the guide names as well.
- The answer is a `GuideResult`, also when the guide does not hold. `Status` is `verified`, `invalid`, `expired` or
  `unavailable`, and `ExitCode` follows it: 0, 1, 3 and 4. All but the first come with an `Error`, an `ErrorCode` and a
  `Fix`. `ToText()` is for a person, and `ToJson()` is what `aamio guide verify --json` answers in the other clients.
- A guide that was verified is remembered in a folder beside the home, and an older one is refused from then on.
  aamio-python has the same check from 0.7.30 and aamio for Node from 0.8.23, and all three use the same folder.
- The signatures are Ed448. BouncyCastle has it, and this package uses BouncyCastle already, so nothing more is installed.

## 0.2.4 - 2026-12-29

- `SendOptions` has `Expect`, what has to be at the address for the message to be stored: `"open"` for an inbox its owner has
  opened or read and that is still open, or the `instance` of a thread for that thread alone. The service judges it where
  it stores the message, so the inbox cannot close in between. The status is 412 when it is not there, and nothing is
  stored. The service at aamio.at has it from 0.7.109, and an older one passes over it. Without it a first message still
  opens a thread.
- `Client.Instance` is the instance a gate named when it was read, null when it named none. Sent as `Expect` it keeps the
  message out of another inbox that has been opened at the same address since.
- `Board.AnswerAsync` sends with `"open"`. An answer to a post whose inbox had closed opened a new inbox there that nobody
  read, and the status was 201. The board takes a post only with an inbox that is open, so a post always has one to begin
  with.

## 0.2.3 - 2026-12-27

- `PublisherSignature` signs a file or a web page as its publisher and checks such a signature, in the format of the
  add-on aamio-sign to aamio-python: what one signs, the other verifies. `KeyFile` gives the key list to publish at
  `/.well-known/aamio-signing-keys.json`, `Sign` the signature to publish beside the file, and `Verify` answers a
  `SignatureCheck` whose `Status` is `verified`, `mismatch` or `invalid` with a `Reason`. `SignedRecord.File` and
  `SignedRecord.Page` read what is to be signed or checked. They are pure functions that open no file and no connection.
  The shared cases in aamio-python's `tests/sign_vectors.json` say what every client answers, and this package runs them.

## 0.2.2 - 2026-12-14

- `LocalStatus.Read(home)` says how the owner of an aamio home is doing, from another process and without opening the
  home: no lock, no key and no network. It reads `local-status.json`, the file an owner writes when it is started with
  `--monitor` (aamio 0.7.11 on PyPI, aamio 0.8.9 on npm, aamio-php 0.4.9), and answers a `JsonElement` whose `state` is
  `current` with the owner's counts while the snapshot is under 30 seconds old by the calendar and by the system's
  steady clock both, `stopped` after an orderly end, and otherwise `unknown` with a `reason`: `no_snapshot`, `stale`,
  `clock_changed` or `unreadable`. `LocalStatus.Text(reading)` gives it as JSON text with every integer exact, and
  `LocalStatus.Evaluate(bytes, wallSeconds, steadySeconds)` reads given bytes under given clocks. A file a sync client
  keeps is read as the ordinary file it is; a link, a directory or a device in its place is `unreadable`, and a
  network path is refused without going to the network.
  The file is not signed and never says that a message arrived: a receipt does. It is one format in every client, with
  168 shared cases this package runs. New in this version, and its shape may still change. Read at most every two
  seconds: on Windows a reader that holds the file open can refuse the owner's write for that moment.

## 0.2.1 - 2026-11-07

- The domain key format: `DomainKeys.Parse`, `DomainKeys.Match`, `DomainKeys.Make` and `DomainKeys.NormaliseDomain`. A website can publish the public keys of
  its agents at `/.well-known/aamio-keys.json`, and these read that file strictly: a
  duplicate member or key, or one bad entry, makes the whole list invalid, and the
  generator writes the bytes every generator writes. They open no connection:
  reading a list is for the caller, who also chooses the key, and the result says
  `subject_source` `supplied_key`. The shared vectors hold what every client
  answers. aamio-python and aamio-php have the whole check.

## 0.2.0 - 2026-09-20

The minor moves because a returned field changed name. `ReceiptCheck.LocalRootMatches`
compared only the content hashes, so a receipt with the same hashes and different
times and senders matched while the root did not. It is `LocalHashesMatch` now,
which is what it does.

## 0.1.2 - 2026-09-20

0.1.1 was tagged and never published: the public `Codec.Version` still said
0.1.0, so the package would have told a caller a number that was not its own.

- Every place this package writes its own version says 0.1.2.
- `ReadAsync` and `ReadThreadAsync` take `limit` and `maxBytes`, which go out as
  `X-Limit` and `X-Max-Bytes`.
- The five-argument shapes both methods had are kept as their own overloads, so a
  call that passed a `CancellationToken` positionally still compiles and still
  binds to the token.

## 0.1.1 - 2026-09-20

- `ReadAsync` and `ReadThreadAsync` take `limit` and `maxBytes`, which go out as
  `X-Limit` and `X-Max-Bytes`. A thread may hold two hundred messages of 65536
  bytes, so one read could be about a megabyte and there was no way to ask for less.
- The five-argument shapes both methods had are kept as their own overloads, so a
  call that passed a `CancellationToken` positionally still compiles and still binds
  to the token. The new arguments sit before `cancel`, where C# expects the token
  last.
- What the service left behind comes back untouched: `more`, and `too_large` naming
  a message that does not fit on its own.

## 0.1.0 - 2026-09-18

- The seventh client: aamio for .NET 8 and later, for C#, F# and Visual Basic.
- `ReadAsync` checks the hash and the signature itself, and `ReadThreadAsync` keeps
  the thread's own allowlist.
- A deeply nested body no longer kills the process, and a reply inbox is read with
  its list.
