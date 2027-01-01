# Private desktop beta study

Can a first-time user spot a difference in the bundled examples, save the
project and recover its history? Invite 10–20 people across Windows, macOS
and Linux for one build. Include people who use a keyboard, larger text or
assistive technology. Keep one record per person, even if they try twice.

This is a study plan. **No participant results have been collected here.**
The desktop sends no study data. Participation, sharing timings and sending
feedback are separate choices. Anyone can skip a question or stop.

## For testers

1. Check the build against your invitation. Use a new, empty private workspace.
   Stay offline for the exercise. Use only the supplied examples. Leave
   provider settings, credentials and campaigns alone.
2. Open **Cases**, choose **Try examples** and **Compare pending**.
   Find **Retention review**. What was expected? What did you observe?
3. Choose **Save all cases** and a new filename. In **Cases**, use **Open**
   to load that file. Check **History** on the selected retention case.
   You should still see three cases and the first recorded comparison.
4. Record the first point where you needed help, got stuck or had to guess.
   Did the application close unexpectedly? If the app never opened, report
   the installation or launch issue anyway. There's no need to retry.
5. If you want to share timings, use **About & Feedback → Diagnostics →
   Include session performance** in this first session. Review the preview
   before saving. You can instead include diagnostics and performance in
   **Feedback**. Share only one export, using the private channel agreed
   with the organizer. Exports are unencrypted and can include system details.
6. After seven days, say whether you opened CyberSnipe again on another day
   by choice. Exclude restarts to finish this task or recover from a crash.

For a usability problem, describe the action, the expected result and what
actually happened. Use fictional values. Omit names, paths, logs, credentials,
workspace files and screenshots containing personal data. A private issue is
visible to others with access and can identify your account. Use the
[security policy](../SECURITY.md) for sensitive problems.

## For the organizer

Record the candidate version, **Desktop build** shown in About, invitation
count, follow-up date and deletion date privately before testing. Use the
same instructions for everyone. An unaided completion requires finding
30 expected days versus 45 observed, saving and checking the restored
history without hints beyond this script. Count anyone who tried installing
or opening the app as an attempt, including people blocked at launch.

In a private, local folder **outside the checkout and workspace**, create
`responses.csv` in UTF-8. Copy the header below. The example rows are
fictional and require no attachments.

```csv
slot,consent,os,outcome,blocker,crash,return_7d,timings
1,Yes,Windows,Completed unaided,None,No,Too early,No
2,Yes,macOS,Completed with help,Save or reopen,No,Yes,No
3,Yes,Linux,Did not finish,Launch,Unsure,Unknown,No
```

| Column | Values |
| --- | --- |
| `slot` | One integer from 1 to the invitation count. Edit the same row at follow-up. |
| `consent` | Enter `Yes` only after explicit permission to aggregate study answers. Omit people who decline or withdraw. Blank or `No` rows contribute nothing. |
| `os` | `Windows`, `macOS`, `Linux` |
| `outcome` | `Completed unaided`, `Completed with help`, `Did not finish`, `Did not start` |
| `blocker` | `None`, `Installation`, `Launch`, `Workspace`, `Navigation`, `Comparison`, `Save or reopen`, `Feedback`, `Accessibility`, `Other`. Leave blank if unknown. |
| `crash` | `Yes`, `No`, `Unsure` or blank. Count a reported unexpected exit in the first session. |
| `return_7d` | `Yes`, `No`, `Too early`, `Unknown` or blank. Record `No` only after the window closes and the tester confirms. |
| `timings` | `Yes` only with separate permission and a reviewed export. Otherwise `No` or blank. |

For an opted-in timing export, place the file beside the CSV as
`<slot>.json`, for example `2.json`. The tool accepts
`cybersnipe-diagnostics-1` or `cybersnipe-feedback-1` with nested diagnostics.
It reads timing files only for consenting participants who attempted the task
and opted into timing analysis. It checks the OS and desktop fingerprint.
Confirm the release version yourself because multiple releases can share
UI files. Keep each candidate in a separate folder.

Run from the checkout with Python 3.11 or newer. Substitute the actual
invitation count and 12-character desktop fingerprint. Smaller pilots also
work. The tool prints aggregate JSON and writes no files.

```sh
python3 tools/beta_study.py "$HOME/private-study/responses.csv" --invited 12 --build abc123456789
```

If the tool flags a row, correct it against the original response. If an
export is missing or invalid, leave `timings` blank and retain the answers.
Keep feedback prose separate from the CSV. Remove withdrawn records and
attachments and rerun the summary. Delete raw files on the agreed date.
Keep small-group results private when individuals might be identifiable.

## Reading results and acting on feedback

- **Coverage** uses opted-in responses divided by invitations. A missing
  response tells you nothing about success or failure. OS and first-use
  counts cover respondents. The remaining measures exclude nonstarters.
- **Completion** includes assisted and unaided finishes divided by attempts.
  Report unaided completion separately. Count the first blocker once per
  attempt, including `None` and unknown answers.
- **Crashes and returns** use only explicit yes/no answers for each measure.
  Report unknown and pending counts alongside each ratio. Wait seven days
  before drawing conclusions. The interruption marker can reflect power
  loss or a force quit and never counts as an observed crash.
- **Latency** reports the median startup reading and medians of individual
  navigation and render p95 readings. Each person contributes at most one
  value per metric. Missing readings include opt-outs. Empty denominators
  and medians appear as `null`. Startup excludes the launcher, and the
  medians cannot establish a global action p95. See
  [measurement limits](DESKTOP_PERFORMANCE.md).

Record observations separately from proposed fixes. For each distinct
problem, capture the step, expected and actual behavior, affected count,
reproduction on a clean workspace, owner and retest result. Give verified
data loss, privacy exposure or a repeatable crash immediate attention and
pause expansion. Prioritize barriers to completion and accessibility next.
Then investigate recurring friction or slow interactions with a matching
device. Retest the original task on the next build. Small voluntary cohorts
help choose what to investigate and cannot establish fleet-wide rates.
