#!/bin/sh
# ssh runs this to ask for a password; onion.py puts it in the environment of that one process.
printf '%s\n' "$NASEEJ_ASK"
