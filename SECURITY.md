# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories: open the
[Security tab](https://github.com/rajyavardhan01/modelbom/security) of this repository and
choose **Report a vulnerability**. Do not open a public issue for security problems.

Include the modelbom version, a description of the issue, and a minimal reproduction. Send
reproductions as a script that *generates* the hostile input rather than as an attached
binary artifact.

You can expect an acknowledgement within 7 days. Fixes are released as patch versions and
credited in the changelog unless you prefer otherwise.

## Scope

In scope: crashes, hangs or excessive resource use triggered by crafted files, any path by
which modelbom executes or deserializes scanned content, and detection bypasses for the rules
it documents.

Detection gaps for patterns modelbom does not claim to cover are welcome as regular feature
requests.

## Supported versions

Only the latest release receives security fixes during the 0.x series.
