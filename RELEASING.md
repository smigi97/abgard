# Releasing

Release tags are signed with an SSH key. This repository is configured for it
(repository-local git config):

```
gpg.format = ssh
user.signingkey = ~/.ssh/abgard_signing.pub
tag.gpgSign = true
gpg.ssh.allowedSignersFile = .github/allowed_signers
```

On a new clone, set the same four values. `.github/allowed_signers` lists the public
keys allowed to sign releases.

## One-time GitHub setup

Add the same public key as a **signing key** so GitHub shows tags and commits as
Verified: GitHub → Settings → SSH and GPG keys → New SSH key → Key type **Signing Key**,
paste `~/.ssh/abgard_signing.pub`.

## Steps

1. All CI jobs green on `main`.
2. Move the "Unreleased" entries in `CHANGELOG.md` under the new version and date;
   commit.
3. Tag and sign (asks for the key's passphrase):

   ```bash
   git tag -s v0.1.0 -m "abgard 0.1.0"
   git tag -v v0.1.0        # must print: Good "git" signature for 41800071+smigi97@…
   ```

4. Push the tag: `git push origin v0.1.0`.
5. Build the image with the version stamped in:

   ```bash
   docker build --build-arg VERSION=v0.1.0 -t abgard:v0.1.0 .
   ```

6. Create the GitHub release from the tag, with the CHANGELOG section as notes.

Never move or re-use a published tag; release a new patch version instead.
