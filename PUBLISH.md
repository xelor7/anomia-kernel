# anomia-kernel → your GitHub (60 seconds, no git client needed)

1. github.com/new → repository name: **`anomia-kernel`** → visibility **Public** → **Create**
   (leave it empty: no README, no .gitignore, no license)
2. Download `anomia-kernel-full.zip` (Drive s21 folder), unzip anywhere
3. GitHub → your new repo → **Add file → Upload files** → drag ALL files/folders from the
   unzipped `anomia-kernel/` folder (keep the folder structure; GitHub web accepts folder drags)
   → Commit: `anomia-kernel v1.0.0-HZH4`
4. **Final release (GitHub makes it real):** repo → **Releases → Draft a new release** →
   Choose a tag → type `v1.0.0-HZH4` → "Create new tag on publish" → title:
   `anomia-kernel v1.0.0-HZH4` → paste `RELEASE-NOTES.md` text → attach the built module zip
   (`out/anomia-root-magisk-module-v1.0.0-HZH4.zip` from `packaging/build-module.sh`, or grab
   `anomia-root-magisk-module.zip` from Drive — same content) → **Publish release** ✅
5. The moment the repo exists, the Actions release workflow is live (any future tag
   `v*` auto-builds + publishes the module zip).

Fork-based alternative for **anomia-os** (same pattern): fork `jesvi-eulah/Jesvi-iOS`,
rename to `anomia-os` (Settings), upload `anomia-os-r9s-kit.zip` contents per its `APPLY.txt`.

**Or skip all of it:** send me a GitHub Personal Access Token (repo scope) and I create both
public repos + the release directly from here.
