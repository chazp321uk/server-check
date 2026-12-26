# server-check

One read-only script that checks whether an Ubuntu or Debian server running apps in Docker is safely set up. It changes nothing. Each line is PASS, FAIL or SKIP, and the exit code is the number of FAILs.

```
sudo bash server-check.sh                      # the server
sudo bash server-check.sh example.com          # also HTTPS on your domain
sudo bash server-check.sh example.com --local  # test the domain against this machine before DNS points here
```

## What it checks

- the firewall is on and denies incoming by default
- only SSH, 80 and 443 listen on the network
- no container publishes a port that skips the ufw firewall (Docker writes its own rules, so `ufw deny` does not block a published port)
- the Docker control port is not open
- every container is running and restarts by itself
- SSH refuses passwords and root
- fail2ban or CrowdSec watches SSH
- security updates install by themselves
- a scheduled backup job exists (it does not test that the backup restores)
- no `.env` secrets file is readable by every user
- no reboot is waiting, and the system disk is under 90% full
- with a domain: HTTPS answers and plain HTTP is redirected

## Tested

Run on a clean Debian 12 cloud image before and after an install: see `examples/`. On the bare machine it reports eight failures; on the finished install all sixteen lines pass. One correction was made after that run: Debian's own `dpkg-db-backup` timer is no longer counted as a backup job, and the bare-machine example shows the corrected line. It has not been run on other distributions.

## Want the fixed setup done for you?

The same author sells install kits for n8n, Uptime Kuma, Vaultwarden, PrivateBin and Gitea that set all of this up with one command, each proved from nothing on a clean server, including a restore after the data is destroyed: [Proven Fix install kits](https://proven-fix.cinder457345.workers.dev/s/selfhost) ([proof](https://proven-fix.cinder457345.workers.dev/proof/selfhost)).

Written with AI tools. Licence: MIT.
