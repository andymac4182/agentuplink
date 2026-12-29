# Signing the Mac programs of a release

macOS refuses to run a program that a browser downloaded unless an Apple
developer signed it and Apple has checked it ("notarized" it). The release
workflow does both, once it has the owner's Apple credentials. **Until then it is
off**, and the macOS archives ship unsigned and say so in their `README.txt`.

## What it does

`sign` in [`release.yml`](../.github/workflows/release.yml) runs after every
archive is built, on one Mac for both kinds of Mac:

1. It signs each program with a Developer ID, the hardened runtime and Apple's
   timestamp ([`sign_macos_release.py`](../scripts/sign_macos_release.py)).
2. It sends all of them to Apple in one upload and waits up to 30 minutes for the
   answer.
3. It packs the archives again under the same names, with new checksums.

`verify` then unpacks each archive on another machine and refuses it unless every
program is signed by the right team and Apple confirms that it notarized it. The
attestation comes after that, so it covers the signed files.

- **Never quietly unsigned.** While signing is on, a release whose signing fails
  is not published. The old releases stay.
- **The key is kept from everybody else's code.** The job compiles nothing, so no
  dependency's build script runs beside it. Its secrets belong to an environment
  that only `main` may use. A pull request never reaches the job.

## Switching it on

You need a paid membership of the Apple Developer Program, and you must be its
Account Holder: Apple lets nobody else make this certificate by hand.

**1. The certificate.** In Xcode, open Settings, Accounts, your team, Manage
Certificates, and add a **Developer ID Application** certificate. In Keychain
Access, find it under My Certificates and export it, with its key, as
`certificate.p12`. Give the file a long password.

**2. The key for notarization.** In App Store Connect, open Users and Access,
Integrations, App Store Connect API, and make a **team** key with the Developer
role. Download `AuthKey_….p8`, which Apple offers once, and note the key's ID and
the issuer ID above the list. A key of one person has no issuer ID and does not
work here.

**3. The environment**, which only `main` may use. The repository's
`release-signing` environment and its single `main` branch rule were verified
on 29 December 2026. These commands apply when setting it up:

```text
gh api -X PUT repos/andymac4182/agentuplink/environments/release-signing -F 'deployment_branch_policy[protected_branches]=false' -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST repos/andymac4182/agentuplink/environments/release-signing/deployment-branch-policies -f name=main
```

**4. The secrets.** The last three ask for the value, so that it stays out of the
shell's history:

```text
base64 -i certificate.p12 | gh secret set MACOS_CERTIFICATE_P12 --env release-signing -R andymac4182/agentuplink
gh secret set NOTARY_KEY_P8 --env release-signing -R andymac4182/agentuplink < AuthKey_XXXXXXXXXX.p8
gh secret set MACOS_CERTIFICATE_PASSWORD --env release-signing -R andymac4182/agentuplink
gh secret set NOTARY_KEY_ID --env release-signing -R andymac4182/agentuplink
gh secret set NOTARY_ISSUER_ID --env release-signing -R andymac4182/agentuplink
```

Keep both files in your password manager and delete them from the disk. Never
commit them: this repository is public.

**5. The switch**, last. It is the ten-character team ID, which is not a secret,
and it is a variable of the *repository*, because the environment's own are not
known yet when GitHub decides whether to run the job:

```text
gh variable set MACOS_SIGNING_TEAM_ID -R andymac4182/agentuplink --body TEAMID1234
```

The next release is signed. Then try it as someone does who downloads it with a
browser: [line 6 of the list](t3-connect-acceptance.md#the-released-files-on-a-mac).

## Later

- **Switch it off** with `gh variable delete MACOS_SIGNING_TEAM_ID`. The next
  release is unsigned and says so.
- **Apple does not answer in time:** run the failed jobs again.
- **The certificate runs out** after five years. What was signed before stays
  valid, because of the timestamp. Make a new one and replace the first secret and
  its password.
- **A key leaked:** revoke it with Apple at once, and only then replace it.

## Limits

- A lone program cannot carry Apple's answer with it, so a Mac asks Apple the
  first time it runs one. A Mac that is offline then may refuse it.
- macOS may still ask once whether to open a program from the internet.
- The Windows programs are not signed. The Node addon of
  [the npm package](embedding-guide.md) is not signed here either.
