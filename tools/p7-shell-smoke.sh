# phase 7 shell smoke test -- executed by /bin/shell.bex in script mode.
#
# Purpose: exercise the phase 7 shell WITHOUT keyboard input on the serial line, so the
# headless acceptance run can assert real behaviour instead of "the prompt appeared".
# Every command below produces a deterministic serial line.
#
# THIS HEADER IS THE AUTHORITATIVE SOURCE for the phase 7 predicates. The acceptance
# script (tools/phase7-selftest.ps1) copies the strings below verbatim; it must never
# guess wording, because a guessed string fails for the wrong reason and hides the real
# result (the phase 6 lesson: an audit that reports "missing" because of wording is worse
# than no audit).
#
# Expected serial output (order matters):
#   /                                 <- pwd (init's cwd is /)
#   p7-start                          <- builtin echo
#   21                                <- cat /etc/motd | wc -c   (the motd fixture is exactly 21 bytes)
#   21                                <- wc -c < /etc/motd      (input redirection + PATH lookup)
#   Banix phase 5 rootfs              <- head -n 1 /etc/motd
#   Banix phase 5 rootfs              <- grep Banix /etc/motd   (hit)
#   grep-hit-rc=0                     <- $? after the grep hit
#   grep-miss-rc=1                    <- $? after a grep MISS (the miss prints nothing)
#   one                               <- ';' sequence, first command
#   two                               <- ';' sequence, second command
#   and-ok                            <- true && echo and-ok   (&& runs on success)
#   or-ok                             <- false || echo or-ok   (|| runs on failure)
#   status=1                          <- false ; echo status=$?  ($? is the raw exit code)
#   var=hello                         <- X=hello ; echo var=$X  (variable expansion)
#   quoted=hello world                <- echo "quoted=hello world" (quotes preserved)
#   sh: nosuchcmd_xyz: not found      <- unknown command
#   rc=127                            <- $? after an unknown command (POSIX 127)
#   p7-smoke-ok                       <- final marker, proves the script ran to the end
#
# The script ends with `exit 3`, so init prints "init: shell exited with code 3" -- the
# single end-to-end summary assertion for the phase 7 shell scenario.
#
# Notes:
#   * /etc/motd comes from mkinitramfs.py's built-in fixtures and is exactly
#     "Banix phase 5 rootfs\n" = 21 bytes. If that fixture ever changes, the two 21s
#     below change with it -- keep them in sync.
#   * / is a tmpfs (writable); do NOT use /tmp, which only exists in the phase 5 selftest.
#   * External commands (wc/head/grep) are resolved through PATH, so this also covers
#     PATH lookup; `wc -c` must print the bare count with no filename, because the pipe
#     case gives it no filename.
#   * Nothing here needs a keyboard, and nothing blocks: a black hole in any step shows up
#     as missing output rather than as a hang.

pwd
echo p7-start
cat /etc/motd | wc -c
wc -c < /etc/motd
head -n 1 /etc/motd
grep Banix /etc/motd
echo grep-hit-rc=$?
grep zzz_no_such_text /etc/motd
echo grep-miss-rc=$?
echo one; echo two
true && echo and-ok
false || echo or-ok
false; echo status=$?
X=hello; echo var=$X
echo "quoted=hello world"
nosuchcmd_xyz
echo rc=$?
echo p7-smoke-ok
exit 3
