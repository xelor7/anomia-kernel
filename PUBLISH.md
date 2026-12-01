# anomia-kernel — publishing and release notes

This tree already lives at [xelor7/anomia-kernel](https://github.com/xelor7/anomia-kernel).
This file remains for whoever maintains the work after thee.

## Cutting a release

1. Bump versions (`magisk-module/module.prop`, `tune/module.prop`), update `RELEASE-NOTES.md`
2. `git tag vX.Y.Z-HZH4 && git push origin vX.Y.Z-HZH4` — the release workflow then builds the
   module zip and publishes the release by itself
3. Attach any additional artifact (the tune module zip) to the release by hand

## What belongs in a release, and what never does

Belongs: installable zips built from this tree, checksums, honest notes.
Never: anyone's token, IMEI, EFS, private-drive links, or firmware pieces of Apple's or
Samsung's beyond what the GPL requires Samsung themselves to publish.

## Rebuilding the module for new firmware

`docs/REBUILD.md` holds the order of work: new vermagic in, Samsung's GPL source fetched,
KernelSU rebuilt, artifact checksummed, version bumped, tagged.
