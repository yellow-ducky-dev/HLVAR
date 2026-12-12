# Revision kit for NL2026-0571 (deadline 29 Dec 2026)

## 1. Copy into your repo (prototype/ folder)
Overwrite `hlvar_daemon.py` and `test_hlvar.py`, add `reclaim_impact.py`.
Put `bench/` and `figures/` anywhere in the repo, then `git add`, commit and push.

## 2. On your Kali lab machine (isolated, as before)
    cd hlvar/prototype
    python3 test_hlvar.py                          # expect: Ran 13 tests ... OK
    python3 reclaim_impact.py --check-parse        # expect: selftest OK
    sudo python3 lab_experiment.py --check         # expect: PREFLIGHT OK
    # one quick trial of each condition first (about 3 minutes):
    sudo python3 reclaim_impact.py --trials 1 --out results_impact_try --relax-apparmor
    # if it prints outcomes (not ERROR), run the real campaign (about 40 minutes):
    sudo python3 reclaim_impact.py --trials 10 --out results_impact --relax-apparmor

## 3. Send back
Zip the folder `results_impact` (impact_results.csv, impact_summary.md, the *_dhclient.log and *_audit.jsonl files),
plus the terminal output if any trial says ERROR. This script was NOT run by me (no Kea in my sandbox): only its parser
and classifier were self-tested, so expect to need one round of fixes if the first trial errors.
