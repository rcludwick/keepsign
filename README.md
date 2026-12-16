# keepsign

keepsign signs the command-line tools you choose with a certificate of your
own, so that macOS remembers its privacy answers for them across upgrades.
It is a small Python program for macOS with no dependencies beyond Python
3.11 or newer.

## The prompt that keeps coming back

If you run command-line tools from background jobs, editors or agents, you
have probably seen a dialog like this one:

> **"uv" would like to access files on a removable volume.**
>
> [Don't Allow] [Allow]

You click Allow, and the tool gets on with its work. A week later you run
`brew upgrade`, and the same dialog appears again, as if you had never
answered it. The same thing happens for Documents, Desktop, Downloads,
network volumes and the other protected places, and for tools installed with
pip, pipx or `uv tool` as much as for Homebrew ones.

The rest of this section explains why that happens. If you only want the
fix, skip to [Installing keepsign](#installing-keepsign).

### What macOS is remembering

The dialog comes from a part of macOS called **TCC**, short for
Transparency, Consent and Control. TCC stands between programs and the
places Apple considers private. The first time a program reaches for one of
them, TCC asks you, and it writes your answer into a small database.

An answer is only useful if macOS can tell, next time, that it is looking at
the same program. A file name won't do: anything can be called `uv`. So TCC
stores a rule along with the answer, called the program's **designated
requirement**. It is a one-line statement about the program's code
signature that any genuine copy of the program satisfies. You can print a
program's designated requirement yourself:

```console
$ codesign -d -r- /path/to/some/tool
designated => identifier "com.example.tool" and certificate leaf = H"3f2a…"
```

That example is the usual shape for a program signed with a certificate:
"its identifier is `com.example.tool`, and it was signed by the certificate
whose SHA-1 fingerprint is `3f2a…`". Every future version signed by the same
certificate under the same identifier passes that test, so macOS keeps
honouring your answer after an upgrade.

One more detail matters here. TCC asks about the program *responsible* for
an access, which isn't always the program doing it. When you type a command
in Terminal, Terminal is usually the one asked about. When a tool is started
by a background job, or by an app that hands responsibility to it, the tool
itself is asked about, and so are the accesses of anything it starts: a
Python script run by `uv` is reported as `uv`.

### Why the prompt comes back after an upgrade

On a Mac every program has to carry a code signature, but a signature
doesn't have to involve a certificate. Homebrew bottles, pip wheels and most
other open-source binaries carry an **ad-hoc** signature: the linker signs
the file with no identity at all, recording only a hash of its contents.
`codesign` shows it like this:

```console
$ codesign -dv /opt/homebrew/bin/uv
Executable=/opt/homebrew/Cellar/uv/0.13.16/bin/uv
Identifier=uv-55554944…
CodeDirectory v=20400 size=… flags=0x20002(adhoc,linker-signed) …
Signature=adhoc
```

With no certificate to point at, the only designated requirement macOS can
build for such a file is "a file with exactly this hash" (a `cdhash`). The
next release of the tool is a different file with a different hash, so TCC
treats it as a program it has never seen, and asks again. Notice also the
identifier: the linker made it up from the file name and a hash, so it
changes from build to build too.

### What keepsign changes

keepsign makes a certificate that lives only in your login keychain, and
signs each tool you list with it under a fixed identifier (by default the
tool's name, such as `uv`). The tool's designated requirement becomes

```
identifier "uv" and certificate leaf = H"<your certificate's fingerprint>"
```

and that stays the same however many times the tool is upgraded, as long as
each new build is signed again before it runs. keepsign can install a small
background job that does exactly that whenever a tool's folder changes.

After the first signing macOS asks one last time, because the requirement
changed from the old hash to the new rule. From then on it remembers.

## Installing keepsign

keepsign needs macOS and Python 3.11 or newer. Install it as a standalone
tool with uv or pipx, straight from GitHub:

```bash
uv tool install git+https://github.com/rcludwick/keepsign
```

```bash
pipx install git+https://github.com/rcludwick/keepsign
```

Either puts a `keepsign` command on your PATH (in `~/.local/bin` by
default).

## Making the certificate, once

```bash
keepsign make-cert
```

This makes a self-signed certificate called "keepsign local signing" and
puts it, with its private key, in your login keychain. Step by step, it:

1. makes a key and a certificate with `/usr/bin/openssl`, marked for code
   signing only (it can't act as a certificate authority, and it can't be
   used for websites or mail), valid for ten years;
2. bundles them into a temporary `.p12` file with a throwaway password;
3. imports that into the login keychain with `security import`, allowing
   `/usr/bin/codesign` to use the key without asking each time;
4. marks the certificate as trusted for code signing with
   `security add-trusted-cert`. **macOS asks for your login password here.**

All of this happens in a temporary folder that is deleted afterwards, even
when a step fails, so the only lasting copy of the key is in your keychain.

Then run the first signing by hand (see [Adding tools](#adding-tools)
first if you haven't listed any):

```bash
keepsign sign
```

If macOS asks whether `codesign` may use the key "keepsign local signing",
click **Always Allow**. The background job can't click anything, so this is
the moment to answer.

If an identity with that name already exists, `make-cert` refuses and tells
you how to delete it; `--force` makes a second one anyway. If it exists but
macOS doesn't trust it (an earlier `make-cert` stopped before the trust
step), delete it first with the command `make-cert` prints, then run
`make-cert` again. `--name` picks a
different name and records it in the config.

## Adding tools

Tell keepsign which tools to look after. A bare name is looked up on your
PATH every time keepsign runs, and symlinks are followed to the real file,
so Homebrew's versioned `Cellar` folders are handled for you:

```console
$ keepsign add uv
added uv (/opt/homebrew/bin/uv -> /opt/homebrew/Cellar/uv/0.13.16/bin/uv, identifier "uv") to ~/.config/keepsign/config.toml
run `keepsign sign` to sign it now
```

It doesn't matter how the tool was installed. If `uv` came from
`pip install uv` into a virtual environment, or from `pipx` or `uv tool`,
the `uv` binary lives in that environment's `bin` folder; `keepsign add uv`
picks whichever `uv` is first on your PATH, and you can give a path instead
to choose one exactly:

```bash
keepsign add ~/.venvs/work/bin/uv
```

A path is stored as an absolute path, and it may be a symlink too.

Some more examples:

- **Python.** The Pythons that uv installs live in
  `~/.local/share/uv/python/`, and each one is a single file keepsign can
  sign. `uv python install 3.13` also puts a `python3.13` link to it in
  `~/.local/bin`, so `keepsign add python3.13` works. Homebrew's Python is
  different: its `python3` leads to a small stub inside `Python.framework`
  that starts the real interpreter from a `Python.app` bundle inside the
  framework, and macOS gives the permission to that bundle. Signing the stub
  would change nothing, and keepsign v0.1 doesn't sign bundles, so keepsign
  refuses it (see [What keepsign refuses](#what-keepsign-refuses)).
- **podman's `vfkit`.** podman starts its virtual machines with a helper
  called `vfkit`, and it is `vfkit` that touches your disk images. Find it
  with `brew list podman | grep vfkit` (or `brew list vfkit` if it is its
  own formula on your system), then add it by a path that survives upgrades:
  prefer the `/opt/homebrew/opt/<formula>/…` link over the versioned
  `/opt/homebrew/Cellar/<formula>/<version>/…` folder. `vfkit` needs a
  special entitlement to run virtual machines; keepsign keeps it, as
  described under [Risks and limits](#risks-and-limits).

The identifier defaults to the name as you wrote it: `uv` for `uv`, `vfkit`
for `…/vfkit`. Use `--identifier` to choose another:

```bash
keepsign add python3.13 --identifier python3
```

`keepsign list` shows the list, and `keepsign remove <name or path>` takes
one off it. Removing a tool doesn't change its signature; reinstalling it
does (see [Undoing everything](#undoing-everything)).

## Signing the listed tools

```console
$ keepsign sign
uv: signed /opt/homebrew/Cellar/uv/0.13.16/bin/uv with "keepsign local signing" as "uv" (was ad-hoc); macOS asks once more, then remembers
vfkit: /opt/homebrew/Cellar/podman/6.2.1/libexec/podman/vfkit is already signed with "keepsign local signing"
```

For each tool, keepsign first asks `codesign` whether the file already
satisfies `identifier "<id>" and certificate leaf = H"<your certificate>"`.
If it does, there is nothing to do, so running `keepsign sign` again and
again is harmless. If not, it signs it:

```bash
codesign --force --sign <fingerprint> --identifier <id> \
         --preserve-metadata=entitlements,flags,runtime <file>
```

`codesign` writes a new file in place of the old one, so a copy of the tool
that is running at that moment carries on undisturbed.

- `--quiet` prints only what changed and what failed, each line with a
  date. The background job uses it.
- `--force` also signs tools that carry a Developer ID or Apple signature,
  which are otherwise skipped.

`keepsign sign` exits with 0 when every listed tool is signed or was
skipped for a stated reason (not installed, refused, signed by a vendor),
and with 1 when a signing failed or timed out, or there is no certificate.

## Re-signing automatically after upgrades

```bash
keepsign install-agent
```

This writes a launchd job, `~/Library/LaunchAgents/com.github.rcludwick.keepsign.plist`,
and loads it. launchd then runs `keepsign sign --quiet --auto`:

- whenever one of the folders holding your listed tools changes, for
  example `/opt/homebrew/bin` after a `brew upgrade` re-points its symlinks,
  or `~/.local/bin` after a `uv tool upgrade` (for a tool added by a path
  through Homebrew's `/opt/homebrew/opt/…` links, `/opt/homebrew/opt` is
  watched as well, since an upgrade re-points the link there);
- once an hour, in case a change slipped past the folder watch;
- at login.

The job remembers your PATH and the location of your config from the moment
you install it, since launchd would otherwise start it with a bare PATH.
`keepsign add` and `keepsign remove` update the job by themselves when it is
installed, so the watched folders always match the list. Its output goes to
`~/Library/Logs/keepsign.log`.

There is a window after an upgrade in which the new build hasn't been
signed yet. It usually closes within seconds, when the folder watch fires;
at worst it lasts until the hourly check. If the tool happens to reach for
a protected folder in that window, macOS asks once more.

If signing a tool fails (a keychain dialog nobody answered, say), the
automatic runs leave that tool alone for an hour, and say so once in the
log. Without that, a failed attempt that touches a watched folder would wake
the job again, and fail again, every 30 seconds. It doesn't matter whether
launchd started the run because of a folder change or the hourly timer: the
`--auto` flag the job passes is what turns this on, and it is simply "at
most one try per tool per hour after a failure". The next try comes from the
first run after the hour is up, which is the hourly one at the latest. A new
build of the tool (a different file) is tried at once, and a
`keepsign sign` you run by hand always tries everything. The failure times
are kept in `~/.local/state/keepsign/failures.json`.

`keepsign uninstall-agent` unloads the job and deletes its file.

## Checking what is signed

`keepsign status` shows every listed tool, where it really lives, how it is
signed now and whether it needs signing. It never changes anything.

```console
$ keepsign status
config:   ~/.config/keepsign/config.toml
identity: "keepsign local signing" (0123456789abcdef0123456789abcdef01234567)
agent:    installed and loaded (~/Library/LaunchAgents/com.github.rcludwick.keepsign.plist)

uv
  path:          /opt/homebrew/Cellar/uv/0.13.16/bin/uv  (via /opt/homebrew/bin/uv)
  signed:        keepsign
  identifier:    uv
  needs signing: no

ruff
  path:          /opt/homebrew/Cellar/ruff/0.14.2/bin/ruff  (via /opt/homebrew/bin/ruff)
  signed:        ad-hoc
  identifier:    ruff-55554944a1b2c3d4  (pinned: "ruff")
  needs signing: yes

gh
  path:          /opt/homebrew/Cellar/gh/2.80.0/bin/gh  (via /opt/homebrew/bin/gh)
  signed:        Developer ID (Developer ID Application: Example Corp (ABCDE12345))
  identifier:    gh
  needs signing: no, skipped (Developer ID signatures are left alone unless `keepsign sign --force`)
```

"signed" is one of: `ad-hoc`, `unsigned`, `keepsign` (your certificate),
`certificate (<name>)` (some other certificate of your own),
`Developer ID (…)`, `Apple` or `Apple-issued (…)`.

## The config file

keepsign keeps its list in `~/.config/keepsign/config.toml` (or under
`$XDG_CONFIG_HOME` if you set it; `KEEPSIGN_CONFIG` names a file outright).
`add` and `remove` edit it for you, but it is plain TOML:

```toml
identity = "keepsign local signing"   # the certificate's name
timeout = 20                          # seconds allowed per codesign or security call

[[tool]]
name = "uv"                           # looked up on PATH, symlinks followed

[[tool]]
name = "python3.13"
identifier = "python3"                # default: the name as written

[[tool]]
path = "/opt/homebrew/opt/podman/libexec/podman/vfkit"
```

## Risks and limits

keepsign changes the signatures of programs on your Mac, so it is worth
knowing exactly what that means.

### What the new signature keeps

A code signature carries more than a fingerprint. It also holds the
program's **entitlements** (special permissions it asks the system for,
such as `com.apple.security.virtualization`, which `vfkit` needs to run
virtual machines), its **flags**, and whether it uses the **hardened
runtime**. Throwing those away can break a tool: without its entitlement
every podman machine stops starting. So keepsign always signs with
`--preserve-metadata=entitlements,flags,runtime`. It deliberately does not
keep the old designated requirement, since replacing that is the whole
point.

### What keepsign refuses

- Anything in macOS's own folders: `/System`, `/usr/bin`, `/bin`, `/sbin`,
  `/usr/sbin`, `/usr/libexec`, whether named directly or reached through a
  symlink. `--force` doesn't change this.
- Anything inside an `.app` bundle. An app's nested code has to be signed
  from the inside out, which v0.1 doesn't do.
- Anything inside a `.framework` folder, such as Homebrew's Python. A
  framework's programs are usually stubs that start an app bundle inside
  the framework, and macOS asks about that bundle, not the stub.
- Files that aren't Mach-O binaries, such as the small Python scripts pip
  makes for console commands. macOS asks about the program that runs a
  script, not the script, so signing the script would change nothing; sign
  the interpreter instead.
- Tools that already carry a Developer ID or Apple signature are skipped
  unless you pass `--force`. Their designated requirement is already stable
  across upgrades, and re-signing them would throw away their notarization.

  **Be careful with `--force`.** Some vendor-signed programs carry
  *restricted* entitlements, which macOS honours only under the vendor's
  own signature, or use *library validation*, which lets them load only
  libraries signed by the same team. Re-signed with your certificate, such a
  program keeps those settings but no longer qualifies for them, and macOS
  kills it the moment it starts. If that happens, reinstall the tool.

### What your own certificate is not

Your certificate is trusted by your Mac only, and only for code signing. It
is not a Developer ID and not notarization: nobody else's Mac trusts it, so
don't copy signed binaries to other machines expecting anything of it.
Gatekeeper is unaffected for tools installed by Homebrew, pip or uv, since
those aren't quarantined in the first place.

### What it means for the safety of your answers

With an ad-hoc signature, a permission you give `uv` belongs to that exact
file. With keepsign, it belongs to anything signed by your certificate under
the identifier `uv`. The key sits in your login keychain, and `codesign` may
use it without asking, so any program running as you could sign itself as
`uv` and inherit `uv`'s permissions. A program running as you can already do
a great deal, but this is a real difference, so list only the tools you
want to keep answering for, and don't give them more access than they need.

### Package managers

Homebrew and pip don't check the signatures of files they have already
installed, so a re-signed tool upgrades and uninstalls normally. pip's
record of file hashes no longer matches the re-signed binary, which only
matters to tools that verify installed files. Reinstalling a tool restores
its original signature.

### Why it can't hang

Every `codesign` and `security` call is cut off after 20 seconds (the
`timeout` setting), with a one-line warning, so a keychain dialog that
nobody is there to answer can never wedge the background job. The tool is
then left as it was, and the next run tries again.

## Undoing everything

1. Stop the background job:

   ```bash
   keepsign uninstall-agent
   ```

2. Put back the original signatures by reinstalling the tools, for example
   `brew reinstall uv`, `uv tool install --reinstall <tool>`, or
   `pip install --force-reinstall <package>` inside its environment.

3. Delete the certificate and its key. Find its fingerprint, then delete it
   along with its trust setting:

   ```bash
   security find-identity -p codesigning
   ```

   ```bash
   security delete-identity -Z <SHA-1> -t ~/Library/Keychains/login.keychain-db
   ```

4. Remove keepsign's config, state and log, and keepsign itself:

   ```bash
   rm -rf ~/.config/keepsign ~/.local/state/keepsign ~/Library/Logs/keepsign.log && uv tool uninstall keepsign
   ```

   (or `pipx uninstall keepsign`).

The answers you gave macOS stay in System Settings → Privacy & Security
(Files and Folders, Full Disk Access and so on), where you can switch them
off.

## Command reference

| Command | What it does |
|---|---|
| `keepsign make-cert [--name NAME] [--force]` | makes the signing certificate in your login keychain, once |
| `keepsign add <name or path> [--identifier ID]` | adds a tool to the list |
| `keepsign remove <name or path>` | takes a tool off the list |
| `keepsign list` | shows the list |
| `keepsign status` | shows how each listed tool is signed and whether it needs signing |
| `keepsign sign [--quiet] [--force] [--auto]` | signs every listed tool that needs it (`--auto` is for the launchd job) |
| `keepsign install-agent` | installs the launchd job that re-signs after upgrades |
| `keepsign uninstall-agent` | removes that job |

## Running the tests

The tests use fake `codesign`, `security`, `openssl` and `launchctl`
scripts and temporary folders, so they never touch your keychain, launchd
or any real binary:

```bash
uv run pytest
```

The fakes are named through environment variables (`KEEPSIGN_CODESIGN`,
`KEEPSIGN_SECURITY`, `KEEPSIGN_OPENSSL`, `KEEPSIGN_LAUNCHCTL`,
`KEEPSIGN_LAUNCH_AGENTS`, `KEEPSIGN_CONFIG`, `KEEPSIGN_STATE`), which you can also use to try
keepsign safely.

## License

MIT. See [LICENSE](LICENSE).
