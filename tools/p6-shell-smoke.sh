# phase 6 shell smoke test -- executed by /bin/shell.bex in script mode.
#
# Purpose: exercise the shell WITHOUT needing keyboard input on the serial line,
# so the headless acceptance run can assert real behaviour rather than "the
# prompt appeared". Every line below produces a deterministic serial line.
#
# Expected serial output (order matters):
#   /                                <- pwd (init's cwd is /)
#   hello from shell                 <- builtin echo
#   redirected                       <- cat /p6out.txt after  >  redirection
#   redirected                       <- cat after  >>  (first line still there)
#   appended                         <- cat after  >>  (both lines)
#   sh: bogus_cmd: not found         <- unknown command, script continues
#
# Notes:
#   * / is a tmpfs (writable), so /p6out.txt works. Do NOT use /tmp: it only
#     exists in the phase-5 selftest, not on a normal boot.
#   * External commands (e.g. /bin/echo.bex) need SYS_spawn, which may still be
#     pending; when it returns ENOSYS the shell prints an error and continues,
#     so this script stays runnable either way.
#   * The script ends with exit 3 on purpose: init prints
#     "init: shell exited with code 3", which is the single summary assertion.

pwd
echo hello from shell
echo redirected > /p6out.txt
cat /p6out.txt
echo appended >> /p6out.txt
cat /p6out.txt
bogus_cmd
exit 3
