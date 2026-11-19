# JetsamEvent fixtures

Synthetic JetsamEvent reports for the unit tests in `checks/reports.rs` and
`emergency.rs`. They follow the shape macOS writes to
/Library/Logs/DiagnosticReports (and Retired/, prefixed `Retired-`): the
one-line JSON header, then the body with the same keys and key order as a
real report, cut to a handful of processes (killed ones plus one or two
with no kill).

Nothing in them identifies a Mac or a person: the incident id, crash
reporter key and every process uuid are all zeros, the hardware model is
the placeholder `Mac00,0`, times are in UTC (+0000), and the processes are
macOS system daemons (`healthappd`, `chronod`, `mds_stores`, ...) with
pids and page counts that identify nothing.

| file | kill reasons | expected result |
|---|---|---|
| JetsamEvent-2026-11-12-113725.ips | per-process-limit x2 | info |
| JetsamEvent-2026-11-12-140732.ips | per-process-limit x1 | info |
| Retired-JetsamEvent-2026-11-12-112715.ips | per-process-limit x1 | info |
| JetsamEvent-2026-11-15-174309.ips | low-swap x4, idle-exit x3, per-process-limit x1 | error, reports signal |
| JetsamEvent-2026-11-17-184210.ips | per-process-limit x1 | info |
