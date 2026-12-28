# Am I Affected? · recording guide

**Start with the sample.** A real advisory and the real matching engine run against a simulated Mac. This route works offline, needs a built scanner and no assistant, and never shows your actual packages. Use a fresh Terminal window around 90 columns by 28 lines. Increase the font, silence notifications and capture only the window below its title bar.

## Take 1 · 35 seconds

In a local Rust build, open `amiaffected-mac-sample.command` or run this from the project or native release folder.

```sh
./amiaffected-mac demo --walkthrough
```

The demo pauses on the finding. **Start capture after the first screen appears.**

| Shot | What to say |
|---|---|
| 0–6 s · show the title | “A critical security alert drops. My first question is always the same. Am I affected?” |
| 6–15 s · point at the arrows | “This is a sample Mac with a real bug. My AI browser helper runs Node, and Node has loaded a vulnerable copy of Brotli.” |
| 15–23 s · show the risk and advice | “Brotli unpacks web data. Just receiving a bad response could crash the helper. Here’s which copy to update and what to restart.” |
| 23–35 s · press Return once | “I’m simulating that update. The scanner checks again. See 1.2.1? The helper loaded the fixed copy. That clears this one warning.” |

**Stop before pressing Return a second time.** The next press brings back the shell, which may show your username. For separate clips run `./amiaffected-mac demo` and `./amiaffected-mac demo --after`. A redirected walkthrough prints both screens without waiting.

## Take 2 · live scan, optional

Open `amiaffected-mac-live.command` from the Rust build. It clears the window, uses the saved catalog offline, takes a read-only snapshot and waits at the end. Run it privately once before deciding whether to show it. For a normal command without the pause, use the following.

```sh
./amiaffected-mac scan --scope mac --share
```

The live view hides personal paths, project labels, process IDs, addresses, ports and custom server names. Viewers can still see the names and versions of matched packages, suggested actions, CVEs, counts and coverage warnings. Avoid the live view if that would be sensitive. Keep raw JSON and client settings off camera.

**An example voice-over**
“This is the live check. The first number counts known-exploited bugs that match installed software or settings. The next line tells me what was actually loaded. An old copy in a cache is a different problem from one in a running tool.”

A version match cannot prove a break-in. Zero observed loads cannot rule one out. Treat the results as a snapshot of supported locations. See [how exposure is assessed](exposure.md).
