# Blowfish² (Blowfish Squared)

**Blowfish²** is end-to-end encryption for IRC, the authenticated successor to FiSH (Blowfish). It is meant for any
IRC client, and it travels as ordinary IRC messages, so servers and bouncers need nothing new. Compared with FiSH:

- Messages can't be changed, forged or replayed unnoticed (AES-256-GCM).
- Every query message uses a new key (forward secrecy).
- Identities are pinned, and safety numbers or emoji let you check who you're talking to.
- Handshakes add ML-KEM-768 (post-quantum) on top of P-256 when both sides can.
- Group channels: every member has their own signed key, so members cannot write as each other.
- It works next to FiSH: FiSH clients ignore Blowfish² lines, and FiSH keys keep working.

The protocol is open and described in [docs/FishSquared.md](docs/FishSquared.md), so any client can implement it.

## Clients

| Client | Support |
|---|---|
| [AdiIRC](https://adiirc.com) (Windows, and Linux under Wine) | plugin in this repository, see below |
| cpIRC | built in |

## Blowfish² for AdiIRC

The AdiIRC plugin works **next to FiSH 10** (mirc_fish_10), which stays in charge of normal FiSH keys and DH1080.

### What it does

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

`/fsq help` lists the commands. The same things are in a **BLOWFiSH²** submenu, next to FiSH 10's *FiSH* one, when you
right-click a query, a nick in the nick list, a channel or the server window. It shows the contact's or channel's state
at the top (session, post-quantum, verified; shared key or group channel), and its *Settings* turn post-quantum
handshakes, the ² mark and the DCC folder and port on or off.

The green ² mark goes at the end of a decrypted line, so scripts still see the first word as `$1`; script events that
match a whole line exactly (`on *:TEXT:!cmd:?:`) need a wildcard (`!cmd*`) or `/fsq mark off`.

### How it gets along with FiSH 10

FiSH 10 hooks AdiIRC's network connection, below the plugin. For a nick or channel that also has a FiSH key in
`blow.ini`, FiSH 10 would encrypt the plugin's Blowfish² lines a second time. The plugin therefore reads `blow.ini`:

- the `[FiSH]` settings `process_outgoing`, `encrypt_notice` and `plain_prefix`
- which contacts have a key; the keys themselves are never read

Where FiSH 10 would encrypt, the plugin puts FiSH's plain prefix (`+p `) in front. FiSH 10 then removes the prefix
and sends the Blowfish² line unchanged.

Incoming `+OK` lines are still decrypted by FiSH 10; the plugin only handles `+FSQ` lines and Blowfish² handshakes.

### Install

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

#### Linux (AdiIRC under Wine)

AdiIRC runs on Linux under Wine with Microsoft's .NET Framework 4.8 in the prefix (`winetricks dotnet48`; Wine's own
wine-mono cannot run AdiIRC). Install the package for your distribution:

| Distribution | Package |
|---|---|
| Ubuntu, Debian, Mint | `sudo apt install ./blowfish2-adiirc_<version>_all.deb` |
| Fedora | `sudo dnf install ./blowfish2-adiirc-<version>-1.noarch.rpm` |
| Others | unpack `blowfish2-adiirc-<version>-linux.tar.gz` and use `./blowfish2-adiirc` from that folder (needs Python 3) |

The package puts the plugin in `/usr/share/blowfish2-adiirc`. Then, as yourself and with AdiIRC closed:

```
blowfish2-adiirc list         # AdiIRC settings folders found, and whether Blowfish² is in them
blowfish2-adiirc install      # copy the plugin into one and add it to its config.ini (asks which, if several)
blowfish2-adiirc update       # after upgrading the package: the new version into every AdiIRC that has it
blowfish2-adiirc uninstall    # remove it again; fish2.dat is kept
```

It looks in `$WINEPREFIX`, `~/.wine`, `~/.local/share/wineprefixes`, Bottles (also the Flatpak), Lutris,
PlayOnLinux and CrossOver prefixes, and for portable copies (`AdiIRC.exe` with `config.ini` next to it) in those
prefixes and in your home folder. Any other folder can be given: `blowfish2-adiirc install <folder with config.ini>`.
`config.ini` is edited the same way as on Windows (encoding and every other line kept, a copy as
`config.ini.before-blowfish2`). A BouncyCastle that another plugin put there is only replaced by a newer one, and is
left in place on uninstall.

The plugin keeps its identity, pins and channel keys in `fish2.dat` in AdiIRC's settings folder. The file is
encrypted for your Windows account (DPAPI), so it only opens there. If it cannot be read (another computer or
account, a reset Windows password), the plugin keeps it as `fish2.dat.unreadable-<date>`, starts a new one and says
so; your contacts are told your identity changed (they check it and `/fsq trust` you, as for any new device).

If something goes wrong, `fish2.log` in the same folder has the start-up line and any errors. An empty file named
`fish2-debug` there also logs every Blowfish² line.

### Building and testing

```
.\build.ps1                                  # tests, plugin, zip, installer and Linux packages in build\ (Inno Setup 6.4+)
.\build.ps1 -SkipTests                       # the same without the tests (they need cpIRC's source)
.\build.ps1 -TestLinux                       # also test the .deb/.rpm/tar.gz in Ubuntu, Debian and Fedora containers
                                             # (the Linux packages are made in WSL with Docker; -SkipLinux leaves them out)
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
