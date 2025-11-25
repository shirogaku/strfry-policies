#!/bin/bash

# Check for dependencies
for cmd in jq openssl; do
  if ! command -v "$cmd" &> /dev/null; then
    echo "Error: $cmd is not installed." >&2
    exit 1
  fi
done

# Load configuration
source ./config.sh

# Read event from stdin
event=$(cat)

# Get event fields
id=$(echo "$event" | jq -r '.id')
pubkey=$(echo "$event" | jq -r '.pubkey')
content=$(echo "$event" | jq -r '.content')
tags=$(echo "$event" | jq -r '.tags')
kind=$(echo "$event" | jq -r '.kind')

# Blacklist pubkey policy
if [ "$BLACKLIST_ENABLED" = "true" ]; then
  if grep -q -x -F "$pubkey" blacklist.txt; then
    echo "{\"id\":\"$id\",\"action\":\"reject\",\"msg\":\"blocked: this pubkey is in blacklist\"}"
    exit 0
  fi
fi

# Whitelist pubkey policy
if [ "$WHITELIST_ENABLED" = "true" ]; then
  if grep -q -x -F "$pubkey" whitelist.txt; then
    echo "{\"id\":\"$id\",\"action\":\"accept\",\"msg\":\"\"}"
    exit 0
  fi
fi

# Filter policy
if [ "$FILTER_ENABLED" = "true" ]; then
  allowed_kinds=$(echo "$FILTER_JSON" | jq -r '.allowed_kinds')

  # If allowed_kinds are specified, check if the event kind is in the list
  if [ -n "$allowed_kinds" ] && [ "$allowed_kinds" != "null" ]; then
    if ! echo "$allowed_kinds" | jq -e ".[] | select(. == $kind)" > /dev/null; then
      echo "{\"id\":\"$id\",\"action\":\"reject\",\"msg\":\"blocked: event kind is not allowed\"}"
      exit 0
    fi
  fi
fi

# Only kind = 1 (Short text note)
if [ "$kind" -eq "1" ]; then
  # Keyword policy
  if [ "$KEYWORD_ENABLED" = "true" ]; then
    while IFS= read -r keyword; do
    if echo "$content" | grep -q -i "$keyword"; then
      echo "{\"id\":\"$id\",\"action\":\"reject\",\"msg\":\"blocked: contains a banned word or phrase.\"}"
      exit 0
    fi
    done < keywords.txt
  fi

  # PoW policy
  if [ "$POW_ENABLED" = "true" ] then
    # Convert hex to binary
    binary_id=$(echo "$id" | xxd -r -p | xxd -b | cut -d' ' -f2- | tr -d ' \n')
    
    # Count leading zeros
    leading_zeros=0
    for (( i=0; i<${#binary_id}; i++ )); do
      if [ "${binary_id:$i:1}" = "0" ]; then
        leading_zeros=$((leading_zeros+1))
      else
        break
      fi
    done

    nonce_tag=$(echo "$tags" | jq -r '.[] | select(.[0] == "nonce")')
    nonce_difficulty=$(echo "$nonce_tag" | jq -r '.[2]')

    if [ "$leading_zeros" -lt "$POW_DIFFICULTY" ] || [ -z "$nonce_tag" ] || [ "$nonce_difficulty" -lt "$POW_DIFFICULTY" ]; then
      echo "{\"id\":\"$id\",\"action\":\"reject\",\"msg\":\"pow: insufficient proof-of-work (difficulty $POW_DIFFICULTY)\"}"
      exit 0
    fi
  fi
fi

echo "{\"id\":\"$id\",\"action\":\"accept\",\"msg\":\"\"}"