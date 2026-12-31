# Self-service bot

Every automatic answer in issues and discussions comes from one workflow,
[`self-service.yml`](../workflows/self-service.yml). It runs the rules in
[`rules/`](rules) one after another, so each new issue or comment starts one
run instead of one per notice.

In discussions, a comment is answered in the thread it was posted in. To stay on topic, the bot
ignores what a comment quotes, and contributors who talk to someone else (they're helping; `/where`
and `/download` still work).

| Rule | What it does |
| --- | --- |
| `unsupported-mac.js` | Closes new issues about Macs older than anything BridgePatcher supports |
| `golden-gate.js` | Explains that macOS 27 and newer can't run on Intel/T2 Macs |
| `pr-download.js` | Answers "how do I download / test this PR?" in pull requests, issues and discussions, and `/download [#PR]`, with a link to that PR's actual build |
| `known-issues.js` | Answers everything listed in [`known-issues.json`](known-issues.json) |
| `site-safety.js` | Answers "is this website / repository safe, official or fake?" for everything in the typosquat and lookalike warning issues. It reads those issues when someone asks, so the answer always matches the latest check, and there's no second list to maintain. Names that look like the project but aren't listed get told that this doesn't mean they're safe |
| `mdm.js` | Doesn't help with bypassing MDM and says so. Anyone who asks how to remove it is asked whether they have the organization's permission or manage its devices. With a yes they get Apple's official steps, otherwise they're told that it's not allowed and can be illegal, and that we can't help. The same goes for brute-forcing or guessing the password of an admin account |
| `issue-title.js` | Asks for a descriptive title |
| `ask-for-versions.js`, `ask-for-mac-model.js`, `ask-for-hackintosh-specs.js` | Ask for missing details and remove the request once they're added |
| `ask-for-panic-log.js` | Asks anyone who reports a kernel panic (in comments too) for the panic log, unless there's a log, a file, a video, or a photo that shows the cause. Photos are read with OCR (`.github/scripts/panic_images.py`). The request is removed once it's answered |
| `printer.js` | Asks anyone who can't print for what's missing of the printer's brand, model, firmware version, driver version and connection, then answers from [`printers.json`](printers.json): whether that printer or version is known not to work on Tahoe, what to do, and how to update the firmware. If the printer isn't supported on Tahoe, or the steps didn't help, it recommends printing from Windows 11 or Linux, or a new printer with AirPrint. If someone replies that they don't have Windows, it explains how to install Windows 11 with Boot Camp |
| `macos-support.js` | Answers "can I install macOS Sierra ... Tahoe on my unsupported Mac?" for the Mac named, from the patcher's own model data: with BridgePatcher (Monterey and newer), without a patcher, with another tool (Big Sur and older), or not at all. Which versions BridgePatcher supports follows the main README |
| `troubleshoot.js` | Answers the problems on the website's troubleshooting pages, the FAQ, how to install a newer macOS with BridgePatcher, how to restore a Time Machine backup (T2 Macs get their own steps), and hardware problems: heat, a worn battery, broken speakers, noisy or broken fans, failing graphics and slow Macs with a hard drive (how to replace it with an SSD) or less than 8 GB of memory (whether and how it can be upgraded). Everything is in [`troubleshooting.json`](troubleshooting.json). For a noise that could be a fan, a speaker or a hard drive, it explains how to tell them apart and gives the repair steps once the person replies. If there's a video of the noise, its sound is checked first (see [Videos of a noise](#videos-of-a-noise)). For batteries it asks for the cycle count first, and for failing graphics, hard drives and memory it asks for the model if it isn't known. Maintainers only get FAQ answers |
| `windows.js` | Answers "how do I install Windows 10 / 11?" with the steps in [`windows.json`](windows.json), which the printer answers use too. Windows 10 is only a step to Windows 11, except on Macs without SSE4.2 (Core 2 and older), which can't run Windows 11 and get ESU or LTSC for updates. Macs from before 2012 install from a DVD, because Boot Camp doesn't support Windows 10 there. If that fails, they get the last Windows version Apple supported on their model first (8.1 or 7). Macs whose processor is on Microsoft's list get FlexTPM first and are advised against skipping the TPM check, because Windows stops getting updates over time then. Others can only skip it, and get the same warning. Upgrading offline is an option |
| `old-alpha.js` | Asks people on alpha 18 or older to update first |
| `applekeystore-timeout.js`, `safari-cryptex-panic.js` | Notices for the AppleKeyStore timeout and the Safari 27.2 panic (checks in `.github/scripts`) |
| `where.js` | Answers `/where <something>`, "where can I find ...?" and "how do I turn on ...?" questions with step-by-step instructions |

Status summaries and trackers (long posts with headings or bold items that
link to many issues, see `isStatusSummary()` in `lib.js`) are never answered:
they list other people's problems and aren't a report or question of their
own. A thread author's later comments under such a post are checked on their own.

The rules only see new posts and edits. For issues that are already open, the job
`panic-backlog` ([`panic-backlog.js`](panic-backlog.js)) runs `ask-for-panic-log.js`
on everyone who reported a panic there. It runs when that rule changes, or by hand:
**Actions → Self-service → Run workflow** with the panic log box ticked.

The T2 status bot runs as a second job in the same workflow. Comments on pull
requests only reach rules marked `pullRequests: true` (`pr-download.js`, and
`known-issues.js` for entries with `"pull_requests": true`).

## Downloading a PR build

Test builds come from "CI - Build BridgePatcher" (`build-release.yml`), which
runs on pushes to branches of this repository, not on pull requests. For a
PR, the bot looks up the build of the PR's latest commit and answers with what
is actually there: a direct link to `BridgePatcher.pkg` and until when it can
be downloaded, or that the build is still running, failed, has expired (a
maintainer can re-run it), that the PR comes from a fork (no builds), or, for
a merged PR, the first build of `main` after the merge. In an issue or
discussion it uses the PR number mentioned (`#123`, a PR link or
`/download #123`); without one it explains where PR builds are.

## Adding a known issue or question

Add an entry to `known-issues.json`. No workflow change is needed.

```json
{
  "id": "short-unique-id",
  "title": "What the issue is (for maintainers)",
  "match": { "all": [
    { "regex": "sks\\s+timeout" },
    { "version_below": "4.0.0.2003000", "if_unknown": false }
  ]},
  "reply": ["Hi @{login}, ...", "", "Please update: {latest}"],
  "labels": ["fixed-in-newer-version"]
}
```

Conditions (they can be nested):

- `{"regex": "...", "flags": "i", "in": "text"}`: `in` is `text` (the comment, or the
  whole post for a new issue/discussion), `post`, `title` or `body`. Flags default to `i`.
- `{"version_in": ["4.0.0.17002", ...]}`: a mentioned version is one of these.
- `{"version_below": "4.0.0.18003", "if_unknown": true}`: the patcher version the
  person mentions is older; `if_unknown` decides what happens when none is mentioned.
- `{"all": [...]}`, `{"any": [...]}`, `{"not": {...}}`.

Optional fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `events` | all | e.g. `["issues.opened", "issue_comment.created"]` |
| `issues`, `discussions` | `true` | Where the entry applies |
| `comments` | `"anyone"` | `"author"`: only the thread author's comments, `"none"`: only the post |
| `skip_maintainers` | `true` | Ignore posts and comments by owners, members and collaborators |
| `pull_requests` | `false` | Also answer comments on pull requests |
| `pr_note`, `pr_note_de` | none | Lines that replace a `{pr_note}` line of the reply in pull requests; elsewhere that line is dropped |
| `questions` | `false` | A how-to answer: maintainers' new issues and discussions get it too, only their comments are skipped |
| `skip_labels` | `["bot-ignore"]` | Threads with these labels are left alone |
| `once` | `"thread"` | `"person"`: answer each person once per thread |
| `marker` | `<!-- known-issue:ID -->` | Hidden marker that stops the bot from answering twice |
| `labels`, `label_style` | none | Labels to add (issues only), e.g. `{"color": "D93F0B", "description": "..."}` |
| `close` | `false` | Close the issue as "not planned" |
| `version_found`, `version_missing` | empty | Text for `{version_text}` (`{version}` works inside `version_found`) |
| `reply_de` | none | German reply, used when the question is in German |
| `unless_notices` | none | Skip when one of these notices applies anyway (`applekeystore`, `safari`) |

Placeholders in `reply`: `{login}` (who triggered it), `{author}` (thread author),
`{version}`, `{version_text}`, `{releases}`, `{latest}`, `{repo}`, `{number}` (issue, PR or
discussion number).

## Adding a printer

`printers.json` holds what `printer.js` knows, so a new printer needs no code. Only
add what the manufacturer says or what a tester confirmed, and put the page it comes
from into `source`. For anything that isn't listed the bot says that it doesn't know.

`firmware` describes the update from macOS or on the printer itself. The Windows steps come after it
for brands with `windows`.

Each brand has `names` and `series` (regular expressions that recognise it), its steps
(`driver`, `firmware`) in English and German, an optional `unlisted` note for models
that aren't listed, `windows` if some of its firmware updates only run on Windows, and `models`, where the first match counts:

| Field | Meaning |
| --- | --- |
| `match` | Model names without spaces and dashes (`"L210"`), letters after them are ignored (`L210W`) unless the list has them too |
| `regex` | Instead of `match`, for a whole family |
| `status` | `unsupported`, `driver` (needs the manufacturer's driver) or `airprint` |
| `driver_below`, `firmware_below` | Oldest version for Tahoe; anyone with an older one is told to update |
| `note` | Extra line for these models |
| `no_firmware` | Replaces the firmware steps, when there's no normal update |
| `source` | Link to the page this comes from |

## Adding a troubleshooting or FAQ answer

Add an entry to `topics` in [`troubleshooting.json`](troubleshooting.json). When a page on the
website changes, change its entry too.

| Field | Meaning |
| --- | --- |
| `match` | Regular expressions, one has to match. For `faq` entries, in a sentence that asks something. Others don't count when they're ruled out ("doesn't overheat") or in a table |
| `problem` | For things people also mention when they work: only answers in a sentence with a question mark or a word like "not", "broke" or "issue" |
| `and`, `unless` | All of these have to match as well / none of these may match |
| `faq` | A question, not a problem: maintainers get an answer too, and it's skipped when another rule already answered |
| `always` | A `faq` entry that is posted even then |
| `mac` | `t2` or `not_t2`: only for these Macs (`not_t2` also when the Mac isn't known) |
| `models`, `required`, `text` | Only for these model identifiers. With `required`, the model has to be known, or `text` has to match |
| `supported` | Not for Macs that BridgePatcher doesn't support |
| `title`, `en`, `de`, `url` | The answer, one string per line, and the page it links to |
| `variants` | Other answers for T2 Macs (`"mac": "t2"`) or for `models`; the first that fits is used. They can have their own `url`. The Mac can also be named earlier in the thread |
| `ask_model` | The general answer asks for the model, and a reply with it gets the variant |
| `between` | A question that finds out which of these topics it is. Left out when only one of them matches |
| `causes`, `heard` | For the question about a noise: what a video of it can show, except on Macs without that part (`not_on`: models, `not_t2`), and what the answer says about it |
| `reply_to`, `reply` | Also matches these expressions once the person got that question |
| `battery` | `ask`, `worn` or `ok`: chosen by the cycle count and condition, limits are in `battery` at the top |

## Videos of a noise

When someone reports a noise and it isn't clear where it comes from, up to 3 attached videos per
person are listened to. [`noise_video.py`](../scripts/noise_video.py) downloads them (GitHub
attachments only) and takes out the first 30 seconds of sound, and [`listen.js`](listen.js) asks
Gemini (secret `GEMINI_API_KEY`) whether it's a fan, a speaker or a hard drive. The picture isn't
sent. Parts that the Mac doesn't have are left out (`causes`), if the model is known. The answer says
what it sounds like, but the repair steps only follow after the test: in tests Gemini was sure
of a hard drive and of a fan for the same video. Without the key, or when something fails, people get the test alone.

To try a video: **Actions → Self-service → Run workflow** with its link. The result is in the job
summary, nothing is posted.

## Language

Questions in German get German answers: the `/where` and how-to answers, and
known-issues entries that have a `reply_de`. Names of windows, tabs, settings
and buttons stay in English, because that's what the app shows.

Every other language goes through [`translate.js`](translate.js): the post is
translated to English before the rules see it, and their reply is translated back,
with the English original folded in below. German replies that a rule doesn't have
are translated too. Rules don't have to do anything for this; just write them in
English. It uses the Gemini free tier (secret `GEMINI_API_KEY`). Without the key, or when Gemini
fails, the rules see the original text and answer in English. Translated lines that
changed a link, code, a mention or HTML are replaced by the English line. The job
`panic-backlog` doesn't translate.

## `/where` and how-to questions

Anyone can comment `/where <something>` in an issue or discussion, for example
`/where verbose`, `/where auto updates` or `/where build_efi`. Questions like
"How do I turn on verbose mode?", "Where can I find the boot picker option?",
"Wie aktiviere ich Verbose?" or "Wo finde ich die Update-Einstellungen?" are
answered on their own when a setting or button matches clearly.

The answer names the window, tab and section and the description shown in the
app, then gives the steps: what to open, what to tick, pick or click (untick
for "how do I turn off ..."), and what happens afterwards, for example that
OpenCore settings only take effect after **Install OpenCore** and a restart.
Those "afterwards" texts are in `AFTER_CHANGE` and `BUTTON_AFTER` in the index
script, in English and German. Other words people use for a setting ("boot
text instead of the Apple logo" for Verbose, "build OpenCore" for Install
OpenCore) are in `ALIASES` there.

How-to and download questions are answered for anyone who opens a new issue or
discussion with one, maintainers included. Comments by maintainers are skipped,
since they usually answer someone else.

Questions about things outside the app, like resetting NVRAM, the boot menu
keys or building BridgePatcher from source, are entries in `known-issues.json`.
When one of them answers, the how-to search stays quiet, and so does the PR
download answer (unless someone typed `/download`). How to build from source is
also answered in pull requests.

The index comes from [`self_service_index.py`](../scripts/self_service_index.py),
which reads the GUI code with `ast` on every run. New settings in the Settings,
OpenCore or macOS Configuration windows show up by themselves. A new window
needs one line in `SCREENS` there, saying how to get to it.

