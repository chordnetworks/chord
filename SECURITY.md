# Reporting a security problem

If you find a security problem in Chord, please tell us privately, so it can
be fixed before anyone else knows about it.

**How:** use GitHub's private vulnerability reporting, on this repository's
*Security* tab, *Report a vulnerability*. Only Chord's maintainers see the
report. Please do not open a public issue or pull request for it.

Tell us what you found, the version or commit, and how to reproduce it, as
far as you can. A rough report is better than none.

**What happens next:**

1. We acknowledge the report within 3 working days.
2. We tell you within 10 working days whether we agree it is a problem,
   and what we plan to do.
3. We keep you told as the fix progresses, and agree with you when it will
   be made public. We aim to publish a fix within 90 days of your report,
   sooner for a serious problem.
4. We credit you in the advisory, unless you would rather we did not.

**What is in scope:** the code in this repository: the connector, the
relay and `chord ca`. [How Chord is built](docs/public/architecture.md) says
what each is meant to guarantee, and what it does not: for example, a relay
reads the traffic it forwards, by design, so that is not a vulnerability. A
problem in Chord's hosted service can be reported the same way.
