# Blowfish² for AdiIRC

A plugin that lets [AdiIRC](https://adiirc.com) talk **Blowfish²** with cpIRC users and other Blowfish² clients. Blowfish² is
the authenticated successor to FiSH that cpIRC introduced. Compared with FiSH (Blowfish):

- Messages can't be changed, forged or replayed unnoticed (AES-256-GCM).
- Every query message uses a new key (forward secrecy).
- Identities are pinned, and safety numbers or emoji let you check who you're talking to.
- Handshakes add ML-KEM-768 (post-quantum) on top of P-256 when both sides can.

The protocol is described in [docs/FishSquared.md](docs/FishSquared.md).

The plugin works **next to FiSH 10** (mirc_fish_10), which stays in charge of normal FiSH keys and DH1080.

## What it does

- **Queries:** when someone with Blowfish² is in a query with you, the plugin sets up a session automatically.
  - It starts after a FiSH DH1080 key exchange, or by hand with `/fsq start <nick>`.
  - From then on your lines to them are encrypted with Blowfish², and theirs are decrypted. Decrypted lines end with a
    small green ² (`/fsq mark off` removes it).
  - Sessions are **post-quantum** (ML-KEM-768 + P-256) when the other side supports it, as cpIRC does. Once a contact
    had such a session, a later handshake without ML-KEM is refused (someone may have stripped it) until you allow it
    with `/fsq classic <nick>`. `/fsq pq off` makes only classic handshakes.
- **Channels with a shared key:** `/fsq key #channel fsq:<key>` encrypts the channel with a shared Blowfish² key, the
  same `fsq:` key cpIRC uses. `/fsq newkey #channel` makes a random one to hand out over a Blowfish² query.
- **Group channels:** `/fsq group #channel` (cpIRC: key `fsq:group`). There is no shared key: every member has an own
  key, handed to each other member over their Blowfish² query, and every line is signed, so members cannot write as
  each other. Keys are renewed when someone leaves, after 500 lines or a week. A line that arrives before its key
  waits and appears once the key is there. `/fsq status #channel` shows who has your key.
- **Encrypted DCC:** `/fsq send <nick> <file>` sends a file end-to-end encrypted through Blowfish² (offer, address
  and transfer key travel inside the query session). Offers from cpIRC appear in the query: `/fsq accept <n>`,
  `/fsq reject <n>`, `/fsq dcc` lists them, `/fsq cancel <n>` stops one. Files go to `Downloads\Blowfish² DCC`
  (`/fsq dccfolder <path>`). Sending is passive by default (the receiver listens), which works behind a router;
  `/fsq send -a` listens here instead (`/fsq dccport <n>` picks the port). Encrypted DCC *chats* are not supported
  yet: chat in the query, which is end-to-end encrypted as well. AdiIRC's own `/dcc` stays as it was.
- **Identities:** the first identity seen for a nick is pinned.
  - If it changes later, Blowfish² with that nick pauses until you check it and run `/fsq trust <nick>`.
  - `/fsq safety <nick>` shows the safety number; `/fsq emoji <nick>` compares emoji live.
  - `/fsq verify <nick>` marks the contact as checked.

`/fsq help` lists the commands.

The green ² mark goes at the end of a decrypted line, so scripts still see the first word as `$1`; script events that
match a whole line exactly (`on *:TEXT:!cmd:?:`) need a wildcard (`!cmd*`) or `/fsq mark off`.

## How it gets along with FiSH 10

FiSH 10 hooks AdiIRC's network connection, below the plugin. For a nick or channel that also has a FiSH key in
`blow.ini`, FiSH 10 would encrypt the plugin's Blowfish² lines a second time. The plugin therefore reads `blow.ini`:

- the `[FiSH]` settings `process_outgoing`, `encrypt_notice` and `plain_prefix`
- which contacts have a key; the keys themselves are never read

Where FiSH 10 would encrypt, the plugin puts FiSH's plain prefix (`+p `) in front. FiSH 10 then removes the prefix
and sends the Blowfish² line unchanged.

Incoming `+OK` lines are still decrypted by FiSH 10; the plugin only handles `+FSQ` lines and Blowfish² handshakes.

## Install

Run `Blowfish2-for-AdiIRC-<version>-setup.exe`:

1. It lists the AdiIRC settings folders it finds (copies that run now first). A portable AdiIRC keeps its settings
   next to `AdiIRC.exe`; an installed one in `%LOCALAPPDATA%\AdiIRC`.
2. Close AdiIRC when asked: it rewrites `config.ini` when it closes.
3. It copies the plugin into `Plugins` and adds `Plugins\Fish2.dll` to `[Plugins]` in `config.ini`. Nothing else in
   that file changes, and a copy is kept as `config.ini.before-blowfish2`.

Uninstalling (Windows Settings › Apps, "Blowfish² for AdiIRC") removes the plugin and its `config.ini` entry, and
keeps `fish2.dat` (your identity and keys). Silent install: `/VERYSILENT /DIR="<AdiIRC settings folder>"` (it does
nothing while that AdiIRC runs).

By hand: copy `Fish2.dll`, `Fish2.Core.dll` and `BouncyCastle.Cryptography.dll` into AdiIRC's `Plugins` folder and
load it with **File › Plugins › Load**. It needs .NET Framework 4.8, which comes with Windows 10 and 11.

The plugin keeps its identity, pins and channel keys in `fish2.dat` in AdiIRC's settings folder. The file is
encrypted for your Windows account (DPAPI), so it only opens there. If it cannot be read (another computer or
account, a reset Windows password), the plugin keeps it as `fish2.dat.unreadable-<date>`, starts a new one and says
so; your contacts are told your identity changed (they check it and `/fsq trust` you, as for any new device).

If something goes wrong, `fish2.log` in the same folder has the start-up line and any errors. An empty file named
`fish2-debug` there also logs every Blowfish² line.

## Building and testing

```
.\build.ps1                                  # tests, plugin, zip and installer in build\ (Inno Setup 6.4+)
dotnet build src/AdiIrcFish2 -c Release     # needs ref\AdiIRCAPIv2.dll (from an AdiIRC install)
dotnet test tests/Fish2.Tests                # interop with cpIRC's implementation (../cpIRC next to this folder)
```

`tests/Fish2.Tests` runs the plugin's engine against a real cpIRC session in-process. cpIRC's source is not public yet,
so the tests only build with a cpIRC checkout in `../cpIRC`. They cover:

- handshakes in both directions, classic and ML-KEM, and the refusal of a stripped ML-KEM offer
- queries, actions and long lines
- `fsq:` channels and group channels (both ways, a line that waits for its key, renewal when a member leaves,
  a line passed off as another member's)
- encrypted DCC with cpIRC's own DCC code over loopback sockets: both directions, passive and active, resume
- the FiSH plain prefix, recovery after a restart

With `FISH2_TEST_ADIIRC=<nick>` and `FISH2_TEST_SERVER=host:port`, the live tests talk to a real AdiIRC with the
plugin: `QueryWithAdiIrc`, and `GroupChannelAndDccWithAdiIrc` (post-quantum session, a group channel, a reconnect,
an encrypted file; needs the test script `fish2live.ini` in that AdiIRC, and `FISH2_TEST_PAYLOAD` = the file it
sends). `FISH2_TEST_NICK` chooses cpIRC's nick for the query test.

## License

MIT, see [LICENSE](LICENSE). BouncyCastle (ML-KEM) is under its own MIT license.
