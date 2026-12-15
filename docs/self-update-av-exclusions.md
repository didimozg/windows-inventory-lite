# Windows agent self-update and endpoint protection

Self-update is disabled on the server by default. An opted-in Windows agent downloads a staged executable, verifies its hash and configured signature policy, and starts a one-time Windows helper task. The helper stops the inventory service, replaces its executable, restarts it and attempts rollback if replacement fails.

Test this on a representative Windows machine before enabling it for a fleet. Endpoint protection can quarantine the staged `.new` file, the update helper or the replacement executable. Review the agent debug log, task result and endpoint protection event details when an update fails.

If the environment requires an application-control exception, scope it to the inventory agent's protected installation directory and its documented helper behavior. Keep package integrity, HTTPS and signature checks enabled according to policy. Broad exclusions are not part of the installer.

Agent packages can also be pushed through WinRM or GPO. These paths remain available when the environment does not permit client-initiated replacement.
