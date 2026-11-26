# Blowfish² for AdiIRC

A plugin that lets [AdiIRC](https://adiirc.com) talk **Blowfish²** with cpIRC users and other Blowfish² clients. Blowfish² is
the authenticated successor to FiSH that cpIRC introduced. Compared with FiSH (Blowfish):

- Messages can't be changed, forged or replayed unnoticed (AES-256-GCM).
- Every query message uses a new key (forward secrecy).
- Identities are pinned, and safety numbers or emoji let you check who you're talking to.

The protocol is described in cpIRC's `docs/FishSquared.md`.

The plugin works **next to FiSH 10** (mirc_fish_10), which stays in charge of normal FiSH keys and DH1080.

## What it does

- **Queries:** when someone with Blowfish² is in a query with you, the plugin sets up a session automatically.
  - It starts after a FiSH DH1080 key exchange, or by hand with `/fsq start <nick>`.
  - From then on your lines to them are encrypted with Blowfish², and theirs are decrypted. Decrypted lines end with a
    small green ² (`/fsq mark off` removes it).
- **Channels:** `/fsq key #channel fsq:<key>` encrypts the channel with a shared Blowfish² key, the same `fsq:` key
  cpIRC uses. `/fsq newkey #channel` makes a random one to hand out over a Blowfish² query.
- **Identities:** the first identity seen for a nick is pinned.
  - If it changes later, Blowfish² with that nick pauses until you check it and run `/fsq trust <nick>`.
  - `/fsq safety <nick>` shows the safety number and emoji to compare with the other person.
  - `/fsq verify <nick>` marks the contact as checked.

`/fsq help` lists the commands.

## How it gets along with FiSH 10

FiSH 10 hooks AdiIRC's network connection, below the plugin. For a nick or channel that also has a FiSH key in
`blow.ini`, FiSH 10 would encrypt the plugin's Blowfish² lines a second time. The plugin therefore reads `blow.ini`:

- the `[FiSH]` settings `process_outgoing`, `encrypt_notice` and `plain_prefix`
- which contacts have a key; the keys themselves are never read

Where FiSH 10 would encrypt, the plugin puts FiSH's plain prefix (`+p `) in front. FiSH 10 then removes the prefix
and sends the Blowfish² line unchanged.

Incoming `+OK` lines are still decrypted by FiSH 10; the plugin only handles `+FSQ` lines and Blowfish² handshakes.

## Not (yet) supported

- **Blowfish² group channels** (`fsq:group`): such lines show a note.
- **ML-KEM (post-quantum) handshakes:** the plugin answers them classically, which the protocol allows.
- **Blowfish²-encrypted DCC:** cpIRC users can turn it off in Settings › DCC.

## Install

1. Copy `Fish2.dll`, `Fish2.Core.dll` and `BouncyCastle.Cryptography.dll` into AdiIRC's `Plugins` folder.
2. Load it with **File › Plugins › Load**. It needs .NET Framework 4.8, which comes with Windows 10 and 11.

The plugin keeps its identity, pins and channel keys in `fish2.dat` in AdiIRC's settings folder. The file is
encrypted for your Windows account (DPAPI), so it only opens there. On another computer or account the plugin
makes a new identity, and your contacts are told it changed (they check it and `/fsq trust` you, as for any new
device).

If something goes wrong, `fish2.log` in the same folder has the start-up line and any errors. An empty file named
`fish2-debug` there also logs every Blowfish² line.

## Building and testing

```
dotnet build src/AdiIrcFish2 -c Release     # needs ref\AdiIRCAPIv2.dll (from an AdiIRC install)
dotnet test tests/Fish2.Tests                # interop with cpIRC's implementation (../cpIRC next to this folder)
```

`tests/Fish2.Tests` runs the plugin's engine against a real cpIRC session in-process:

- handshakes in both directions
- queries, actions and long lines
- `fsq:` channels
- the FiSH plain prefix
- recovery after a restart

With `FISH2_TEST_ADIIRC=<nick>` and `FISH2_TEST_SERVER=host:port`, `QueryWithAdiIrc` talks to a real AdiIRC with
the plugin. `FISH2_TEST_NICK` chooses cpIRC's nick, for example one that has a FiSH key in that AdiIRC's blow.ini.

`build.ps1` makes `build\Fish2-<version>.zip` with the three DLLs and this README.
