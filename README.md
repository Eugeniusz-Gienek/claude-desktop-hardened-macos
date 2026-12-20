# Claude Hardened for macOS

Claude Hardened starts the official Claude Desktop app for macOS in a sandbox. Claude then sees its own home folder and the workspace folders you choose, reaches the internet but not your local network or this Mac's services, and cannot start other apps, change other apps' settings or use the microphone unless you allow it. A shield in the menu bar shows what Claude may access and lets you grant and withdraw access while it runs.

It is the macOS counterpart of the hardened mode of the Gentoo package `app-misc/claude-desktop` (`USE=hardened`) in the [gentooplusplus](https://github.com/Eugeniusz-Gienek/gentooplusplus) overlay. The design is the same; the mechanisms are macOS's own (Seatbelt instead of bubblewrap, a filter proxy instead of a network namespace).

Claude Hardened is an independent project. It is not made, reviewed or endorsed by Anthropic. It does not contain the Claude app: you install Claude from [claude.ai/download](https://claude.ai/download), and Claude Hardened starts that app, unmodified, after checking Anthropic's signature.

**Status: early test version.** The platform-independent core (configuration, sandbox profile, network filter, permissions) is covered by automated tests on Linux and macOS, and every build is tested on macOS runners with the official Claude app. Day-to-day use on a real Mac still needs to be confirmed; see [docs/TESTING.md](docs/TESTING.md).

The full description (what the app can see, network, permissions, configuration, limitations, troubleshooting) is in [docs/hardened-macos.md](docs/hardened-macos.md); the app shows it as **About Hardened Mode**.

## Requirements

- macOS 13 (Ventura) or newer, on Apple silicon or Intel.
- Claude Desktop, installed from claude.ai/download in /Applications.
- iPhone and iPad are not supported and do not need this: apps there already run in Apple's sandbox, and the Claude app there has no local files, programs or servers to confine.

## Installing

1. Install Claude from claude.ai/download, if it is not installed yet.
2. Download `ClaudeHardened-VERSION.dmg` from the [Releases](../../releases) page (or from the artifacts of a workflow run, see below), open it and drag **Claude Hardened** onto **Applications**.
3. Open Claude Hardened from Applications. Builds without a Developer ID are not notarized by Apple, so macOS refuses the first start. Open **System Settings > Privacy & Security**, scroll down and choose **Open Anyway** next to Claude Hardened, then confirm. This is needed once per installed version. Alternatively, in Terminal: `xattr -dr com.apple.quarantine "/Applications/Claude Hardened.app"`.
4. Sign in to Claude once more: the sandbox keeps its own sign-in, separate from the unconfined app.
5. From now on, start Claude from **Claude Hardened**. Remove the normal Claude icon from the Dock: it starts Claude without the sandbox. If Claude was set to open at login, turn that off in **System Settings > General > Login Items** and use **Start Claude Hardened at Login** in the shield menu instead.

### Macs managed by an organization

A Mac managed through MDM (Jamf, Intune and similar) may not allow apps without a Developer ID, may hide **Open Anyway**, or may restrict tools such as `sandbox-exec`. Installing additional software on such a Mac may also require approval under your organization's policies. Check with your IT department before installing, and prefer a build signed with a Developer ID (see Signing and notarization). Claude Hardened reads a system-wide configuration from `/Library/Application Support/ClaudeHardened/hardened.conf`, which an MDM can deploy.

## Using it

- The **green shield** means the default limits apply; **yellow** means something extra is allowed.
- When Claude tries to reach a server on your network or this Mac, a small panel asks you. **Review...** lets you allow it for 15 minutes, 1 hour, 8 hours, until Claude quits, or always.
- When a program in the sandbox starts a server that other computers on your network could reach (one that listens on all addresses), a panel offers to stop it. macOS's sandbox cannot prevent such servers itself; see "Network" in the documentation.
- Links in Claude do not open by default, because whatever macOS opens runs outside the sandbox. Copy a link and choose **Open Link from Clipboard**, or allow opening for the session.
- The microphone is off until you allow it in the shield menu (Claude restarts).
- Settings: **Open My Configuration** in the shield menu. The file uses bash syntax, as on Linux.
- Problems: **Collect Diagnostics** in the shield menu creates a report with the logs and the operations the sandbox refused.

## Building

On a Mac with Xcode or the Command Line Tools:

    scripts/build-app.sh          # build/Claude Hardened.app (Apple silicon and Intel)
    scripts/make-dmg.sh           # build/ClaudeHardened-VERSION.dmg and .zip

On Linux (for example to check a change before pushing), with a Swift toolchain from swift.org:

    scripts/typecheck-linux.sh    # core tests, and a type check of the macOS sources

The type check uses stand-in AppKit modules (`Tests/stubs`); it finds mistakes in this project's code, while only the macOS build checks the use of Apple's interfaces.

## Automated builds with GitHub Actions

The workflow in `.github/workflows/build.yml` builds, tests and publishes the app. No Mac is needed: everything runs on GitHub's macOS machines.

1. **Create the repository** on GitHub, for example `claude-desktop-hardened-macos`. A public repository is recommended: GitHub's macOS machines are free for public repositories, while private repositories use paid minutes at ten times the Linux rate.
2. **Push this code** to the `main` branch. The workflow starts by itself; follow it under the **Actions** tab.
3. **What runs:**
   - *Core tests and type check (Linux)*: the unit tests and the type check of the macOS sources.
   - *Build the app (macOS 15)*: the core tests on macOS, then the universal app, the disk image and the zip file. They appear as the artifact **claude-hardened** on the run's page.
   - *Sandbox tests (macOS 15 and 26)*: each installs Claude Hardened and the official Claude app (from Anthropic's release feed, after checking its signature), then runs `scripts/policy-tests.sh` (about 45 checks of what the sandbox allows and refuses) and a smoke test that starts Claude in the sandbox for 90 seconds and checks that it stays up, reaches Anthropic through the filter, and that the launcher notices a server reachable from the network. Then `scripts/sandbox-diagnose.py` runs common programs (curl, git, zsh, Python, Node.js and others) under the profile and under variants of it, each section and, where needed, each rule left out, and shows which rule a crashing program depends on; it also tests which connections reach servers inside the sandbox. All three run even when an earlier one fails. GitHub no longer offers macOS 13 or 14 machines, so those versions are supported but not tested automatically. The reports (artifacts **reports-macos-NN**: _policy-report.txt_, _smoke-report/_, _diagnose-report.txt_ and the crash reports written during the run) list every operation the sandbox refused; they are the basis for adjusting the profile.
4. **Publish a release** by pushing a version tag:

       git tag v0.1.0
       git push origin v0.1.0

   After the build and the tests pass, the workflow creates a release with the disk image, the zip file and `SHA256SUMS`. Share the release page with your testers.

To check a change without pushing to `main`, open a pull request; the workflow runs for it too. **Re-run jobs** on a run's page repeats a run, for example after GitHub had a temporary problem.

### Signing and notarization (optional)

Without further setup, the app is signed ad-hoc. That is free and sufficient for testing; macOS asks once before the first start (see Installing). For distribution to more people, and for Macs managed by an organization, sign with a Developer ID and have Apple notarize the app:

1. Join the [Apple Developer Program](https://developer.apple.com/programs/) (annual fee), as a person or through your organization.
2. In Xcode or on the developer website, create a **Developer ID Application** certificate. Export it with its private key from Keychain Access as a `.p12` file with a password.
3. In App Store Connect, under **Users and Access > Integrations > App Store Connect API**, create a key with the Developer role and download the `.p8` file. Note the key ID and the issuer ID.
4. In the GitHub repository, under **Settings > Secrets and variables > Actions**, add these secrets (`base64 -i FILE | pbcopy` on a Mac, `base64 -w0 FILE` on Linux):

   | Secret | Value |
   |--------|-------|
   | `APPLE_DEVELOPER_ID_P12` | base64 of the `.p12` file |
   | `APPLE_DEVELOPER_ID_P12_PASSWORD` | its password |
   | `APPLE_NOTARY_KEY_P8` | base64 of the `.p8` file |
   | `APPLE_NOTARY_KEY_ID` | the key ID |
   | `APPLE_NOTARY_ISSUER` | the issuer ID |

From the next run on, the workflow signs with the Developer ID, uses the hardened runtime, sends the disk image to Apple's notary service and staples the ticket. macOS then opens the app without the **Open Anyway** step.

## Reviewing new Claude builds

Before every start, Claude Hardened checks Anthropic's signature on Claude.app and compares the parts that macOS can start outside the sandbox (URL schemes, document types, login items, extensions, helper programs, entitlements) with the builds reviewed before, the macOS counterpart of `HARDENED_REVIEWED` in the ebuild. When they differ, the user sees the differences and starts Claude only after accepting them.

To mark a Claude build as reviewed for everyone: take `review.txt` from the smoke-test report of a workflow run (or run `claude-sandbox check` on a Mac), check its content, and add the fingerprint printed there to `Resources/reviewed-claude.txt`.

## Repository layout

| Path | Content |
|------|---------|
| `Sources/Core` | Configuration, shared folders, sandbox profile, network policy and filter proxy, command protocol (platform-independent, tested on Linux and macOS) |
| `Sources/App` | The macOS app: session, menu bar manager, windows, updater, diagnostics, command line, smoke test |
| `Sources/Shim` | Small C helpers (`sandbox_check`, process information) |
| `Resources` | `Info.plist`, documented default configuration, icon, reviewed Claude builds |
| `docs` | User documentation (Markdown and the rendered page), test guide |
| `scripts` | Build, disk image, notarization, Claude download, policy tests, Linux type check, documentation |
| `Tests` | Core tests and the stand-in modules for the Linux type check |

## License

GPL-2.0-or-later, as the Gentoo package. See [LICENSE](LICENSE).
