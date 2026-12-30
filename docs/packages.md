# Compare installed package files

Use this check after an unexpected change or as part of maintenance. It reads many files and can keep the X200's disk busy. Connect AC power and let any installation or upgrade finish first. Run one of the following commands from the checkout.

```sh
./security-guardian verify
./security-guardian verify --json --strict
```

security-guardian checks the standard Debian package database and runs two local queries as the current user. The dashboard and routine scans skip this work. Neither query installs packages, downloads updates or repairs files.

| Query | What to look for | Time limit |
| --- | --- | --- |
| `dpkg --audit` | Partially installed packages and missing or inconsistent package records | 30 seconds |
| `dpkg --verify-format=rpm --verify` | Differences between installed files and the records dpkg collected at installation | 15 minutes |

## Reading the report

- **High** identifies changes or missing files in common program, library and boot directories. security-guardian uses the path as a priority signal. A library directory can also contain data.
- **Review** covers dpkg audit findings, configuration changes and other file differences. Configuration edits may be intentional. Compare them against maintenance records.
- **Unknown** covers incomplete reads, ambiguous records, inaccessible or empty status files and failed commands. Ordinary users can encounter this for protected files. A missing entry accompanied by an error can indicate that dpkg could not read the metadata.
- **Info** describes the comparison's limits. An empty result means dpkg printed no findings for that query.

security-guardian reads standard output even when dpkg exits successfully. A nonzero exit, decoding error, timeout or more than 512 KiB of combined output from either query makes that query inconclusive. The other query can still report findings. security-guardian suppresses raw diagnostics, paths and package names. For details, run the corresponding query above in a trusted local session and keep its output private. With `--strict`, security-guardian exits with status 1 for any high, review or unknown finding.

## What this can establish

The [Debian dpkg manual](https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html) and [Ubuntu Jammy dpkg manual](https://manpages.ubuntu.com/manpages/jammy/man1/dpkg.1.html) describe the database and verification format. Content comparisons use recorded MD5 values where available. A file type mismatch can also be reported for a path expected to be a regular file. The check cannot establish package authenticity, verify every permission or detect arbitrary extra files.

A compromised system can alter the database, the tools and the files together. If a program or boot file changes unexpectedly, preserve the evidence and investigate from a trusted environment. Verify the installed package version against independently trusted distribution media before considering repair.
