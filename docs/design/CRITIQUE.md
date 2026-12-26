# Design critique

Each round: screenshots at 1440x900, 1920x1080 and 390x844, by day and by night, then the weakest things first. The images of one round
are the "before" of the next.

## Round 1 (`round-1`)

Weak:
- The short names above the threads ran into each other ("ScanWebBeacDNSDow"). Nobody could read them.
- Our own tests looked almost like alerts: both were circles, and there were more tests than alerts.
- All activity sat in a thin strip at the top, because one day was always shown.

Changed: names stand upright and are never cut; own tests became small cross-stitches; the period can be chosen.

## Round 2 (`round-2`, second try in `round-2b`)

Weak:
- Knots and cross-stitches were placed on the host, not on the thread they concern. Some covered each other, and a scan alert could sit
  above "Beacon".

Changed: every mark sits on the thread of its technique. An alert that belongs to no technique of that host sits on the host.

## Round 3 (`round-3`, with the open thread)

Weak:
- A test mark could still cover a real knot.
- After closing a thread, the keyboard focus was lost and started again at the top of the page.
- The spoken name of a button above the cloth did not contain the short name that is visible on it.

Changed: real knots always lie on top; focus returns to the knot that was opened; both names are spoken. Browser tests in
`frontend/e2e/app.spec.ts` hold all three.

## Round 4 (`docs/img/naseej`, on Security Onion data)

Weak:
- The first step of the replay already showed the silent sensor, because a gap starts at the last test packet that arrived. The recorder now waits for one more packet.
- On a phone, an open thread covered the guide, and the replay could not go on. The guide now stays on top.
- The period selector said "3 hours" while one hour was shown.
- The Tuning headline said "hides an attack" although other rules still caught it. It now says that the rule stops reporting it.
