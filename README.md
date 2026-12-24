# VirusProbe

VirusProbe checks files, hashes, URLs, domains, and IP addresses against VirusTotal. It comes as a
command-line tool and a desktop app, both built on the same scanning code. You need a VirusTotal
API key; a free one works.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/gui-dark.png">
  <img alt="The VirusProbe desktop app showing sample scan results" src=".github/images/gui-light.png">
</picture>

## Download

Grab the build for your system from the
[releases page](https://github.com/galactic1000/VirusProbe/releases). Python isn't needed.

| System | Command-line tool | Desktop app |
|---|---|---|
| Windows (x64) | `VirusProbe-CLI.exe` | `VirusProbe-GUI.exe` |
| Linux (x64) | `VirusProbe-CLI-linux` | `VirusProbe-GUI-linux` |
| macOS (Apple Silicon) | `VirusProbe-CLI-macos` | `VirusProbe-GUI-macos.zip` (unzips to the app) |

On Linux and macOS, make a downloaded program executable first, e.g.,
`chmod +x VirusProbe-CLI-linux`. The macOS builds aren't signed, so the first time you open one,
macOS will block it; allow it under System Settings → Privacy & Security. They don't run on Intel
Macs; run from source there.

## Running from source

You need Python 3.15 or newer. On Linux with X11 you may also need your distribution's `libxcb-cursor0`
package for the desktop app.

```bash
pip install -r requirements-cli.txt    # command-line tool
pip install -r requirements-gui.txt    # desktop app
python cli.py --help
python gui.py
```

Wherever this README says `VirusProbe-CLI`, use `python cli.py` instead.

## First run

Save your API key once:

```bash
VirusProbe-CLI --api-key YOUR_KEY --save-api-key
```

Or start the desktop app, which asks for it the first time. Either way it's saved for both
tools, wherever you keep them.

Then check something:

```bash
VirusProbe-CLI -s 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
```

## What you can check

- Files, and folders of files (`-r` to include subfolders; links aren't followed). Only a file's
  SHA-256 is sent, unless you choose to upload it; an upload sends the file and its name, never the
  folder it's in.
- MD5, SHA-1, and SHA-256 hashes.
- URLs, domains, and IPv4 and IPv6 addresses.

A file or item given twice is only looked up once.

Text you paste or list can be mixed: the type of each item is worked out for you, and defanged
forms such as `hxxp://evil[.]com` are fine. A few things are skipped with a hint instead of being
looked up:

- A file name given as an item, like `invoice.pdf`: `.pdf` isn't a real top-level domain, so it
  isn't checked as one. Scan the file with `-f`.
- An email address: VirusTotal can't check those, so you're pointed to its domain.
- An IP range, like `10.0.0.0/8`: VirusTotal can't check those either, so list the addresses.

## Command line

```text
$ VirusProbe-CLI -t 1.1.1.1 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
VirusProbe 1.4.11 · A VirusTotal scanner

[1/2] IP      1.1.1.1
      Clean       1/92  Only 1 of 92 engines flags it as malicious; one listing alone is common for
                  well-known sites
                  Network owner: Cloudflare, Inc. · Network: 1.1.1.0/24 · Reputation: 120

[2/2] Hash    SHA-256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
      Malicious   66/68  66 of 68 engines flag it as malicious; for files, 7 is enough
                  Threat label: virus.eicar/test · File type: Powershell · Name: eicar.com
                  First seen: 2006-05-22

2 items · 1 malicious · 0 suspicious · 1 clean · 0 not found
  Malicious   Hash SHA-256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  66/68
```

`1/92` means one engine flagged it as malicious out of 92 that answered. The summary at the end
lists anything that needs a look. If a script needs the results, write a JSON or CSV report with
`-o` rather than parsing this text.

Some examples:

```bash
VirusProbe-CLI -f setup.exe driver.sys                       # files
VirusProbe-CLI -d ./downloads -r                             # a folder and its subfolders
VirusProbe-CLI -s HASH1 HASH2                                # hashes
VirusProbe-CLI --url "hxxps://login-example[.]com/verify" --ip 203.0.113.7
VirusProbe-CLI -i iocs.txt --fail-on suspicious              # a list file; exit 3 if anything is suspicious
VirusProbe-CLI -d ./samples -o results.csv                   # also write a CSV report
VirusProbe-CLI -d ./samples --upload --upload-filter "*.exe" "*.dll"
```

### Options

| Option | What it does |
|---|---|
| `-f, --file FILE ...` | Files to scan |
| `-d, --directory DIR` | A folder to scan |
| `-r, --recursive` | With `-d`, include subfolders |
| `-s, --hash HASH ...` | MD5, SHA-1, or SHA-256 hashes |
| `--url URL ...` | URLs |
| `--domain DOMAIN ...` | Domains |
| `--ip IP ...` | IPv4 or IPv6 addresses |
| `-t, --target ITEM ...` | Any mix of hashes, URLs, domains, and IPs; the type is detected |
| `-i, --input LIST` | A UTF-8 text file with one item per line; `#` starts a comment |
| `-u, --upload` | Upload files and submit URLs that VirusTotal hasn't seen, and wait for the verdict. Uses more of your quota. |
| `--upload-filter GLOB ...` | With `-u`, only upload files that match. `*.exe` matches the file name; a pattern with a slash, like `*/src/*.dll`, matches the full path. |
| `--upload-timeout MINUTES` | With `-u`, how long to wait for a verdict (default 20; 0 waits as long as it takes) |
| `-o, --output [FILE]` | Write a report. Without a name it's `scan_report_<date>_<time>`, ending in `.json` or the `--format` you chose. |
| `--format {json,csv,txt,md}` | Report format (default: from the file name's extension; JSON if it has none, and an error if it's one it doesn't know) |
| `--fail-on {malicious,suspicious}` | Exit with code 3 if anything is at least this bad |
| `--rpm N` | Requests a minute allowed by your key (default 4, the free limit; 0 for no limit) |
| `-w, --workers N` | Lookups at once (default: same as `--rpm`, or 4 with no limit) |
| `--api-key KEY` | Use this key for this run |
| `--save-api-key` | Save `--api-key` to `.env` |
| `--clear-api-key` | Remove the saved key from `.env` |
| `--clear-cache` | Empty the local cache |
| `--version`, `-h` | Version, help |

The options that take several items also have a plural form (`--files`, `--hashes`, `--urls`, and
so on), and can be given more than once.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan finished. Threats found don't count as a failure, unless you use `--fail-on`. |
| 1 | Some items failed, the report or cache couldn't be written, or the scan stopped early (a rejected key, quota used up) |
| 2 | A mistake in the options, a report path that can't be written, or nothing to scan |
| 3 | `--fail-on` was given and something matched |
| 130 | Stopped with Ctrl+C |

A match for `--fail-on` gives 3 even if some items failed, but 1 if the report couldn't be saved.

## Desktop app

`Add items` takes hashes, URLs, domains, and IPs, pasted or typed one per line, or loaded from a
file; `Files` and `Folder` add files, and you can also drop files and folders onto the window.
Press `Scan` to check everything that's waiting; while it runs, the same button cancels, and
anything unfinished stays in the list for next time.

- The box at the top searches the list by name, path, or hash as you type. Clear it, or press Esc,
  to see everything again.
- The buttons above the table filter by verdict and show how many of each there are; they work
  together with the search. Click a column heading to sort, again to reverse, and a third time to go
  back to the order added.
- Select a row to see its details beside the table, with a link to its VirusTotal page. Drag the
  divider to give either one more room. Double-click a row to open that page.
- Right-click a row (or press the Menu key) to open it, copy it, upload it, or remove it.
- `Save report` writes JSON, CSV, Markdown, or text, chosen by the file extension.
- The text at the bottom right shows whether a key is set and the rate limit; click it to open
  Settings. On a Mac, Settings and About are also in the app menu.
- If a scan finishes while the app is in the background, a notification shows the totals; click it to
  bring the app back.

Keyboard shortcuts (Cmd instead of Ctrl on a Mac):

| Keys | What it does |
|---|---|
| Ctrl+Enter or F5 | Scan, or cancel a running scan |
| Ctrl+N | Add hashes, URLs, domains, or IPs |
| Ctrl+O | Add files |
| Ctrl+S | Save report |
| Ctrl+F or Ctrl+L | Go to the search box |
| Ctrl+C / Delete | Copy / remove the selected rows |
| Ctrl+, | Settings |
| Ctrl+Q | Quit (Linux and Mac; Alt+F4 on Windows) |

Settings holds the API key, the rate limit, parallel lookups, what to do with files and URLs that
VirusTotal hasn't seen, how long to wait for an upload's verdict, the theme, and a button to clear
the cache. For unseen items you can choose:

- Leave as not found (the default; nothing is uploaded)
- Let me choose: an Upload button, so you choose what to upload
- Upload automatically during a scan

## How verdicts are decided

VirusProbe reads VirusTotal's engine counts and applies its own bar, which depends on what was
checked:

| Verdict | Files and hashes | URLs, domains, and IPs |
|---|---|---|
| Malicious | 10% of engines flag it (at least 5) | 5% of engines flag it (at least 5) |
| Suspicious | 1 or more flag it | 2 or more flag it |
| Clean | none flag it | at most 1 flags it |
| Not found | VirusTotal has no record of it, or no engine has reported on it yet | the same |
| Error | the lookup failed; the message says why | the same |

Anything is also Suspicious when 3 or more engines call it suspicious.

The two columns differ because antivirus engines rarely flag a file by mistake, while URL, domain,
and IP verdicts come mostly from blocklists, where well-known services such as public DNS resolvers
often turn up on one list. Bars are a share of the engines that answered, so they keep working as
VirusTotal adds engines: with about 70 file engines, Malicious starts at 7.

Every verdict comes with a one-line reason: under the verdict in the command line, as "Why" in the
app, and in reports. VirusTotal's community reputation score is shown but doesn't affect the
verdict, because it moves with user votes.

## Reports

JSON is meant for scripts. CSV opens directly in Excel; it starts with a byte-order mark so accented
names come through, so in Python read it with `encoding="utf-8-sig"`. Text and Markdown are for
people. Every report has the summary counts and a row per item.

## Settings and local files

Both tools share one folder, so you can move or replace the programs without losing anything:

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\VirusProbe` |
| Linux | `~/.config/VirusProbe` |
| macOS | `~/Library/Application Support/VirusProbe` |

For portable use, e.g., on a USB stick, put an empty `.env` file next to the program, and everything
stays there instead. On a Mac, move the desktop app out of Downloads first, or it may not see the file.

When run from source, they use the project folder. The folder holds two things:

- `.env`: your settings.
- `.cache/vt_cache.db`: past results, so a rescan doesn't use your quota. Results are kept for
  7 days; "not found" only for 1 day, in case someone uploads the item meanwhile.

Settings go in `.env`. The command-line tool also reads environment variables: its options win over
them, and they win over `.env`. The desktop app reads only `.env`.

| Name | Meaning |
|---|---|
| `VT_API_KEY` | Your API key |
| `VT_REQUESTS_PER_MINUTE` | Rate limit |
| `VT_WORKERS` | Lookups at once |
| `VT_UPLOAD_TIMEOUT` | Minutes to wait for an upload's verdict |
| `VT_GUI_UPLOAD_MODE` | Desktop app: `never`, `manual`, or `auto` |
| `VT_GUI_THEME_MODE` | Desktop app: `auto`, `light`, or `dark` |
| `VT_GUI_CONFIRM_CLEAR` | Desktop app: `0` to clear the list without asking |
| `VT_GUI_OPEN_REPORT` | Desktop app: `1` to open a saved report without asking, `0` to never open it |
| `VT_GUI_SETUP_DONE` | Desktop app: `1` once the setup was saved or skipped |

"Don't ask again" (Clear list) and "Remember my choice" (Report saved) write `VT_GUI_CONFIRM_CLEAR`
and `VT_GUI_OPEN_REPORT`; delete the line to be asked again.

## Development

```bash
pip install -r requirements-dev.txt
ruff check .
pytest -q
```

The tests run against an in-memory stand-in for VirusTotal and never contact the real service.

Releases are built by GitHub Actions (`.github/workflows/release.yml`). To build them yourself:

```bash
pip install -r .github/requirements-build.txt
python scripts/update_tlds.py    # optional: refresh the list of top-level domains
pyinstaller scripts/VirusProbe-CLI.spec
pyinstaller scripts/VirusProbe-GUI.spec
```

The programs land in `dist/`.

## License

MIT; see [LICENSE](LICENSE).

The desktop app is made with [Qt and PySide6](https://doc.qt.io/qtforpython-6/), used under the [GNU LGPL, version 3](gui/assets/licenses/LGPL-3.0.txt), which builds on the [GPL](gui/assets/licenses/GPL-3.0.txt). You can change them and build the app with your own copies, as shown above. **About** in Settings links to their source code.
