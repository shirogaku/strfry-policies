#!/bin/bash

# --- Blacklist Policy ---
# Enables/disables the blacklist policy.
BLACKLIST_ENABLED=false

# --- Whitelist Policy ---
# Enables/disables the whitelist policy.
WHITELIST_ENABLED=true

# --- Filter Policy ---
# Enables/disables the filter policy.
# If true, events are checked against the filter rules.
FILTER_ENABLED=true
# Example:
# FILTER_JSON='{"allowed_kinds": [1, 4]}'
FILTER_JSON='{"allowed_kinds": [0, 1, 2, 3, 5, 10000, 10002]}'

# --- Keyword Policy ---
# Only kind 1
# Enables/disables the keyword policy.
# If true, events containing keywords from keywords.txt are rejected.
KEYWORD_ENABLED=false

# --- PoW Policy ---
# Only kind 1
# Enables/disables the PoW policy.
# If true, events are checked for a minimum PoW difficulty.
POW_ENABLED=true
POW_DIFFICULTY=20