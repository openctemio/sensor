### Security: web templates contact only the target

- A web scan template that takes a value from a page no longer sends it to a
  host other than the target. Such templates are excluded from every scan and
  re-verification, and no setting brings them back. This also applies to
  updated, local and custom template sets, which are checked when they run.
- Behaviour change: the excluded templates report nothing, including the key
  checks among them and some checks that append a value from the page to the
  target's address. Such a check still runs where the value can only be a
  path. Organization templates that send page values to another
  host no longer run.
- A template file that cannot be read with certainty is excluded too. A scan
  stops if such a file's path cannot be passed to the scanner; rename it.
- The first run after the template set changes reads its templates: a few
  seconds of CPU and about 300 MB of memory.
