# Security policy

`nilkey` is pre-alpha and has not been independently audited (see
[`AUDIT.md`](AUDIT.md)). Do not store real secrets with it yet.

## Supported versions

Only the latest release, and `main`, are looked at.

## Reporting a vulnerability

There is no private reporting channel at this stage. Open a normal, public
[GitHub issue](../../issues). Because no real secrets should be stored with
`nilkey` yet, a public report does not put anyone's data at risk.

Please include the version (`nilkey --version`), what you did, what you expected
and what happened. Never paste a real password, key or vault file.

There is no promise about how fast a report is answered.

## Known limits

Things that are already known are not vulnerabilities to report again. They are
listed in [`SPEC.md`](SPEC.md) sections 2.2, 7.3, 7.4 and 9.4.
