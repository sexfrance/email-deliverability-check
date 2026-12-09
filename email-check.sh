#!/usr/bin/env bash
# email-check.sh - will my email reach the inbox?
#
# Checks a domain's MX, SPF (with its DNS lookup count), DKIM, DMARC, and for
# a sending IP its reverse DNS (PTR) and public DNS blocklists. Prints a score
# out of 100 and a plain fix for every problem. Runs dig (or host) on your own
# machine: nothing is sent to any service but DNS. --api asks the hosted
# checker at velordp.cloud instead.
#
#   curl -fsSL https://velordp.cloud/email-check.sh | bash -s -- example.com
#   ./email-check.sh example.com --ip 203.0.113.7 --selector s1
#
# by VeloRDP (velordp.cloud) - MIT licence
# https://github.com/sexfrance/email-deliverability-check

set -uo pipefail
set -f # no globbing: DNS answers are split into words and must never expand

VERSION="1.0.0"
API="${EMAIL_CHECK_API:-https://velordp.cloud/api/tools/email-check}"
UA="email-check.sh/${VERSION} (+https://github.com/sexfrance/email-deliverability-check)"

# DKIM selectors tried when none is given (and after the ones that are).
COMMON_SELECTORS="default google selector1 selector2 k1 k2 s1 s2 dkim mail smtp fm1 protonmail zoho sig1 mxvault"
# Public blocklists. Spamhaus refuses queries from big public resolvers
# (8.8.8.8, 1.1.1.1); with your own resolver it answers, and a refusal is
# reported as "not checked", never as a listing.
DNSBL_ZONES="bl.spamcop.net psbl.surriel.com bl.mailspike.net dnsbl-1.uceprotect.net zen.spamhaus.org"

# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_GREEN=$'\033[32m' C_YELLOW=$'\033[33m' C_RED=$'\033[31m' C_BLUE=$'\033[34m' C_DIM=$'\033[2m' C_BOLD=$'\033[1m' C_OFF=$'\033[0m'
else
  C_GREEN="" C_YELLOW="" C_RED="" C_BLUE="" C_DIM="" C_BOLD="" C_OFF=""
fi

err() { printf 'email-check: %s\n' "$*" >&2; }

usage() {
  cat <<EOF
email-check.sh ${VERSION} - email deliverability check for a domain and its sending IP

Usage:
  email-check.sh DOMAIN [options]

Options:
  -i, --ip IP          the IP address your mail server sends from: adds reverse DNS
                       and blocklist checks. "auto" finds this machine's public IPv4.
  -s, --selector NAME  a DKIM selector to check (repeatable). Common ones are tried too.
      --api            ask the hosted checker (velordp.cloud) instead of running dig here
      --json           with --api: print the JSON answer
  -h, --help           show this help
  -V, --version        show the version

Checks: MX, SPF (one record, at most 10 DNS lookups, how it ends, and whether
the IP may send), DKIM (key found, key size), DMARC (policy, reports),
reverse DNS (PTR that points back) and blocklists (${DNSBL_ZONES// /, }).

Exit codes:
  0  no check failed (warnings are fine)
  1  at least one check failed
  2  usage error
  3  dig/host missing, or --api could not reach the checker

Needs dig (dnsutils / bind-utils / bind-tools) or host. openssl, when present,
gives exact DKIM key sizes.

by VeloRDP (velordp.cloud) - https://github.com/sexfrance/email-deliverability-check
EOF
}

# Score: points earned and possible, over the checks that ran.
SCORE=0
SCORE_MAX=0
FAILED=0

# section STATUS TITLE SUMMARY POINTS MAX
section() {
  local status=$1 title=$2 summary=$3 points=$4 max=$5 tag
  case $status in
    pass) tag="${C_GREEN}[PASS]${C_OFF}" ;;
    warn) tag="${C_YELLOW}[WARN]${C_OFF}" ;;
    fail) tag="${C_RED}[FAIL]${C_OFF}"; FAILED=1 ;;
    *) tag="${C_BLUE}[INFO]${C_OFF}" ;;
  esac
  SCORE=$((SCORE + points))
  SCORE_MAX=$((SCORE_MAX + max))
  printf '\n%s %s%s%s: %s\n' "$tag" "$C_BOLD" "$title" "$C_OFF" "$summary"
}

# Indented, wrapped lines under a section.
detail() { printf '%s\n' "$*" | fold -s -w 72 | sed 's/^/       /'; }
record() { printf '%s\n' "$*" | fold -s -w 70 | sed "s/^/       ${C_DIM}| /;s/\$/${C_OFF}/"; }
fix() { printf 'Fix: %s\n' "$*" | fold -s -w 72 | sed 's/^/       /'; }

# ----------------------------------------------------------------------------
# DNS (dig, else host)
# ----------------------------------------------------------------------------
DNS_TOOL=""
if command -v dig >/dev/null 2>&1; then
  DNS_TOOL="dig"
elif command -v host >/dev/null 2>&1; then
  DNS_TOOL="host"
fi

# dns TYPE NAME -> one answer per line (TXT: the record's strings joined).
# For PTR, NAME is the IP address. Returns 0 when the name servers answered
# (with records, or with "no such name / no such record": then it prints
# nothing), and 1 when the lookup itself failed (timeout, SERVFAIL, REFUSED).
# A failed lookup is never reported as a missing record.
dns() {
  local type=$1 name=$2 out status
  if [[ $DNS_TOOL == dig ]]; then
    if [[ $type == PTR ]]; then
      out=$(dig +time=3 +tries=2 +noall +comments +answer -x "$name" 2>/dev/null)
    else
      out=$(dig +time=3 +tries=2 +noall +comments +answer "$type" "$name" 2>/dev/null)
    fi
    status=$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -n 1)
    [[ $status == NOERROR || $status == NXDOMAIN ]] || return 1
    # Answer lines: "name. TTL IN TYPE data..."; keep the data of the asked type
    # (an A query can also return the CNAME it followed).
    out=$(printf '%s\n' "$out" | awk -v t="$type" '!/^;/ && $4 == t {
      line = $0
      for (i = 0; i < 4; i++) sub(/^[^ \t]+[ \t]+/, "", line)
      print line
    }')
  else
    out=$(host -W 3 -t "$type" "$name" 2>&1)
    case $out in
      *"timed out"* | *SERVFAIL* | *REFUSED* | *"no servers could be reached"*) return 1 ;;
    esac
    case $type in
      TXT) out=$(printf '%s\n' "$out" | sed -n 's/^.* descriptive text //p') ;;
      MX) out=$(printf '%s\n' "$out" | sed -n 's/^.* mail is handled by //p') ;;
      A) out=$(printf '%s\n' "$out" | sed -n 's/^.* has address //p') ;;
      AAAA) out=$(printf '%s\n' "$out" | sed -n 's/^.* has IPv6 address //p') ;;
      PTR) out=$(printf '%s\n' "$out" | sed -n 's/^.* domain name pointer //p') ;;
      *) out="" ;;
    esac
  fi
  case $type in
    TXT) printf '%s\n' "$out" | sed -e 's/" "//g' -e 's/^"//' -e 's/"$//' | grep -v '^$' ;;
    A) printf '%s\n' "$out" | grep -E '^[0-9]+(\.[0-9]+){3}$' ;;
    AAAA) printf '%s\n' "$out" | grep ':' ;;
    *) printf '%s\n' "$out" | grep -v '^$' ;;
  esac
  return 0
}

# rcode TYPE NAME -> NOERROR, NXDOMAIN, SERVFAIL... (dig only; "UNKNOWN" with host)
rcode() {
  local code
  if [[ $DNS_TOOL == dig ]]; then
    code=$(dig +time=3 +tries=2 +noall +comments "$1" "$2" 2>/dev/null | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -n 1)
    printf '%s\n' "${code:-TIMEOUT}"
  elif host -W 3 -t "$1" "$2" 2>/dev/null | grep -q 'NXDOMAIN'; then
    echo NXDOMAIN
  else
    echo UNKNOWN
  fi
}

# ----------------------------------------------------------------------------
# IPv4 helpers
# ----------------------------------------------------------------------------
is_ipv4() {
  local IFS=. o
  [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  for o in $1; do ((10#$o <= 255)) || return 1; done
  return 0
}

is_ipv6() { [[ $1 == *:* && $1 =~ ^[0-9A-Fa-f:.]+$ ]]; }

ip4_int() {
  local IFS=. a b c d
  read -r a b c d <<<"$1"
  echo $(((10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d))
}

# ip4_in IP NET BITS
ip4_in() {
  local ip net bits=$3 mask
  ip=$(ip4_int "$1")
  net=$(ip4_int "$2")
  ((bits == 0)) && return 0
  mask=$(((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
  (((ip & mask) == (net & mask)))
}

reverse_ipv4() {
  local IFS=. a b c d
  read -r a b c d <<<"$1"
  printf '%s.%s.%s.%s' "$d" "$c" "$b" "$a"
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# ----------------------------------------------------------------------------
# MX
# ----------------------------------------------------------------------------
check_mx() {
  local mx hosts=0 broken=0 prio host addrs line
  if ! mx=$(dns MX "$DOMAIN"); then
    section info "Mail servers (MX)" "Could not check: the DNS lookup failed. Try again, or use another resolver." 0 0
    return
  fi
  mx=$(printf '%s\n' "$mx" | grep -v '^$' | sort -n)
  if [[ -z $mx ]]; then
    if [[ $(dns A "$DOMAIN")$(dns AAAA "$DOMAIN") != "" ]]; then
      section warn "Mail servers (MX)" "No MX record. Mail to this domain goes to its main address, which works but breaks easily." 8 15
      fix "Add an MX record that names your mail server, for example: ${DOMAIN}. MX 10 mail.${DOMAIN}."
    else
      section fail "Mail servers (MX)" "No MX record and no address: this domain cannot receive email, not even replies or bounces." 3 15
      fix "Receivers often refuse mail from a domain that cannot receive any. Add an MX record for the server or service that receives your mail."
    fi
    return
  fi
  if [[ $mx == "0 ." ]]; then
    section warn "Mail servers (MX)" "This domain publishes a null MX: it says it never receives email." 8 15
    fix "Receivers may refuse mail from a domain that cannot receive replies or bounces. If you send from this domain, publish a real MX record."
    return
  fi
  local out=""
  while read -r prio host; do
    [[ -n $host ]] || continue
    hosts=$((hosts + 1))
    ((hosts > 5)) && continue
    addrs=$( { dns A "$host"; dns AAAA "$host"; } | head -n 3 | tr '\n' ' ')
    if [[ -z ${addrs// /} ]]; then
      broken=$((broken + 1))
      addrs="does not resolve"
    fi
    out+="Priority ${prio}: ${host%.} (${addrs% })"$'\n'
  done <<<"$mx"
  local shown=$((hosts > 5 ? 5 : hosts))
  if ((broken == shown)); then
    section fail "Mail servers (MX)" "${hosts} mail server(s) found, but none resolves." 3 15
  elif ((broken > 0)); then
    section warn "Mail servers (MX)" "${hosts} mail server(s) found; ${broken} does not resolve." 11 15
  else
    section pass "Mail servers (MX)" "${hosts} mail server(s) found, and every one resolves." 15 15
  fi
  while IFS= read -r line; do [[ -n $line ]] && detail "$line"; done <<<"$out"
  ((broken > 0)) && fix "Fix the A records of the mail servers that do not resolve, or remove them from your MX records."
  return 0
}

# ----------------------------------------------------------------------------
# SPF
# ----------------------------------------------------------------------------
SPF_LOOKUPS=0
SPF_RECORDS=0
SPF_PROBLEMS=""
SPF_PTR=0

# spf_of DOMAIN -> the SPF record(s), one per line
# Returns 2 when the lookup failed (not the same as "no record").
spf_of() {
  local txt
  txt=$(dns TXT "$1") || return 2
  printf '%s\n' "$txt" | grep -iE '^v=spf1( |$)'
  return 0
}

# spf_walk DOMAIN DEPTH CHAIN: counts lookups over the include/redirect chain.
spf_walk() {
  local domain=$1 depth=$2 chain=$3 rec count token term name val has_all=0 redirect=""
  SPF_RECORDS=$((SPF_RECORDS + 1))
  if ! rec=$(spf_of "$domain"); then
    SPF_PROBLEMS+="${domain}: the DNS lookup failed."$'\n'
    return
  fi
  count=$(printf '%s' "$rec" | grep -c '^' || true)
  if [[ -z $rec ]]; then
    SPF_PROBLEMS+="${domain} has no SPF record."$'\n'
    return
  fi
  if ((count > 1)); then
    SPF_PROBLEMS+="${domain} has ${count} SPF records."$'\n'
    return
  fi
  for token in $rec; do
    term=$(lower "${token#[+~?-]}")
    case $term in
      all) has_all=1 ;;
      redirect=*) redirect=${term#redirect=} ;;
    esac
  done
  for token in $rec; do
    term=$(lower "${token#[+~?-]}")
    name=${term%%[:/]*}
    case $name in
      include)
        SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
        val=${term#include:}
        if [[ $val == *%* ]]; then
          SPF_PROBLEMS+="include:${val} uses macros, not followed."$'\n'
        elif [[ " $chain " == *" $val "* ]]; then
          SPF_PROBLEMS+="include:${val} loops back into the chain."$'\n'
        elif ((depth >= 10 || SPF_RECORDS >= 25)); then
          SPF_PROBLEMS+="include:${val} not followed: the chain is too long."$'\n'
        else
          spf_walk "$val" $((depth + 1)) "$chain $val"
        fi
        ;;
      a | mx | exists) SPF_LOOKUPS=$((SPF_LOOKUPS + 1)) ;;
      ptr) SPF_LOOKUPS=$((SPF_LOOKUPS + 1)); SPF_PTR=1 ;;
    esac
  done
  if [[ -n $redirect && $has_all == 0 ]]; then
    SPF_LOOKUPS=$((SPF_LOOKUPS + 1))
    if [[ " $chain " != *" $redirect "* ]] && ((depth < 10 && SPF_RECORDS < 25)); then
      spf_walk "$redirect" $((depth + 1)) "$chain $redirect"
    fi
  fi
}

# spf_eval DOMAIN IP DEPTH: sets SPF_RESULT (pass fail softfail neutral none
# permerror temperror unknown) and SPF_MATCH. IPv4 only.
SPF_RESULT=""
SPF_MATCH=""
SPF_EVAL_LOOKUPS=0
spf_eval() {
  local domain=$1 ip=$2 depth=$3 rec token q term name val cidr target match addr redirect="" has_all=0 h
  if ! rec=$(spf_of "$domain"); then SPF_RESULT=temperror; return; fi
  if [[ -z $rec ]]; then SPF_RESULT=none; return; fi
  if (($(printf '%s\n' "$rec" | grep -c '^') > 1)); then SPF_RESULT=permerror; return; fi
  for token in $rec; do
    term=$(lower "${token#[+~?-]}")
    [[ $term == all ]] && has_all=1
    [[ $term == redirect=* ]] && redirect=${term#redirect=}
  done
  for token in $rec; do
    [[ $token == v=spf1 || $token == *=* ]] && continue
    q="+"
    case $token in [+~?-]*) q=${token:0:1} ;; esac
    term=$(lower "${token#[+~?-]}")
    name=${term%%[:/]*}
    if [[ $term == *%* ]]; then SPF_RESULT=unknown; return; fi
    case $name in include | a | mx | exists | ptr)
      SPF_EVAL_LOOKUPS=$((SPF_EVAL_LOOKUPS + 1))
      if ((SPF_EVAL_LOOKUPS > 10)); then SPF_RESULT=permerror; return; fi
      ;;
    esac
    match=0
    case $name in
      all) match=1 ;;
      ip4)
        val=${term#ip4:}
        cidr=32
        [[ $val == */* ]] && cidr=${val#*/} && val=${val%/*}
        is_ipv4 "$val" && ip4_in "$ip" "$val" "$cidr" && match=1
        ;;
      a | mx)
        target=$domain
        val=${term#"$name"}
        cidr=32
        val=${val%%//*} # an IPv6 prefix (a//64) does not apply to IPv4
        if [[ $val == :* ]]; then target=${val#:}; target=${target%%/*}; fi
        [[ $val =~ /([0-9]+) ]] && cidr=${BASH_REMATCH[1]}
        if [[ $name == a ]]; then
          for addr in $(dns A "$target"); do ip4_in "$ip" "$addr" "$cidr" && match=1; done
        else
          for h in $(dns MX "$target" | awk '{print $2}' | head -n 10); do
            for addr in $(dns A "$h"); do ip4_in "$ip" "$addr" "$cidr" && match=1; done
          done
        fi
        ;;
      exists) [[ -n $(dns A "${term#exists:}") ]] && match=1 ;;
      ptr) SPF_RESULT=unknown; return ;;
      include)
        if ((depth >= 10)); then SPF_RESULT=permerror; return; fi
        spf_eval "${term#include:}" "$ip" $((depth + 1))
        case $SPF_RESULT in
          pass) match=1 ;;
          none) SPF_RESULT=permerror; return ;;
          permerror | temperror | unknown) return ;;
        esac
        ;;
    esac
    if ((match == 1)); then
      case $q in
        -) SPF_RESULT=fail ;;
        "~") SPF_RESULT=softfail ;;
        "?") SPF_RESULT=neutral ;;
        *) SPF_RESULT=pass ;;
      esac
      SPF_MATCH="$token in ${domain}"
      return
    fi
  done
  if [[ -n $redirect && $has_all == 0 ]]; then
    SPF_EVAL_LOOKUPS=$((SPF_EVAL_LOOKUPS + 1))
    if ((SPF_EVAL_LOOKUPS > 10 || depth >= 10)); then SPF_RESULT=permerror; return; fi
    spf_eval "$redirect" "$ip" $((depth + 1))
    [[ $SPF_RESULT == none ]] && SPF_RESULT=permerror
    return
  fi
  SPF_RESULT=neutral
}

check_spf() {
  local rec count all="" points=20 status=pass summary token term example
  example="v=spf1 mx -all"
  if [[ -n $IP ]] && is_ipv6 "$IP"; then
    example="v=spf1 mx ip6:${IP} -all"
  elif [[ -n $IP ]]; then
    example="v=spf1 mx ip4:${IP} -all"
  fi
  if ! rec=$(spf_of "$DOMAIN"); then
    section info "SPF" "Could not check: the DNS lookup failed. Try again, or use another resolver." 0 0
    return
  fi
  count=$(printf '%s' "$rec" | grep -c '^' || true)
  if [[ -z $rec ]]; then
    section fail "SPF" "No SPF record: receivers cannot tell who may send mail for this domain." 0 20
    fix "Publish one TXT record on ${DOMAIN} that lists your senders, for example: ${example}. Add an include: for every service that sends for you."
    return
  fi
  if ((count > 1)); then
    section fail "SPF" "This domain has ${count} SPF records: a domain must have exactly one." 2 20
    record "$rec"
    fix "Receivers treat several SPF records as an error and ignore them all. Merge them into one record that starts with v=spf1."
    return
  fi
  for token in $rec; do
    term=$(lower "$token")
    case $term in *all) [[ $term =~ ^[+~?-]?all$ ]] && all=${term%all} && all=${all:-+} ;; esac
  done
  SPF_LOOKUPS=0 SPF_RECORDS=0 SPF_PROBLEMS="" SPF_PTR=0
  spf_walk "$DOMAIN" 0 "$DOMAIN"
  # The top record itself always exists here; only problems further down count.
  local problems
  problems=$(printf '%s' "$SPF_PROBLEMS" | grep -v "^${DOMAIN} has" || true)

  local fixes=()
  if ((SPF_LOOKUPS > 10)); then
    points=$((points - 12)); status=fail
    fixes+=("Your record needs ${SPF_LOOKUPS} DNS lookups; receivers stop at 10 and then treat SPF as broken. Remove include: entries for services you no longer use, or list fixed servers as ip4:/ip6: ranges (those cost no lookup).")
  elif ((SPF_LOOKUPS >= 9)); then
    points=$((points - 2)); [[ $status == pass ]] && status=warn
    fixes+=("${SPF_LOOKUPS} of 10 lookups: one more include: will break SPF.")
  fi
  if [[ -n $problems ]]; then
    points=$((points - 5)); [[ $status == pass ]] && status=warn
    fixes+=("Part of the chain is broken: $(printf '%s' "$problems" | head -n 3 | tr '\n' ' ')")
  fi
  case $all in
    "+") points=$((points - 16)); status=fail; fixes+=("+all lets anyone on the internet send mail as your domain. Change it to -all or ~all.") ;;
    "?" | "")
      if [[ -z $all && $rec == *redirect=* ]]; then :; else
        points=$((points - 6)); [[ $status == pass ]] && status=warn
        fixes+=("End the record with -all (or ~all while you test), so receivers know to distrust other senders.")
      fi
      ;;
  esac
  if ((SPF_PTR == 1)); then
    points=$((points - 2)); [[ $status == pass ]] && status=warn
    fixes+=("The ptr mechanism is deprecated and some receivers skip it. Replace it with ip4:, ip6: or a.")
  fi

  local verdict=""
  if [[ -n $IP ]] && is_ipv4 "$IP"; then
    SPF_RESULT="" SPF_MATCH="" SPF_EVAL_LOOKUPS=0
    spf_eval "$DOMAIN" "$IP" 0
    verdict="Result for ${IP}: ${SPF_RESULT}${SPF_MATCH:+ (matched ${SPF_MATCH})}"
    case $SPF_RESULT in
      fail | softfail | neutral)
        points=$((points - 8))
        if [[ $SPF_RESULT == fail ]]; then status=fail; elif [[ $status == pass ]]; then status=warn; fi
        fixes+=("${IP} is not allowed by your SPF record. If this server sends your mail, add ip4:${IP} before the all at the end.")
        ;;
      permerror) points=$((points - 8)); status=fail; fixes+=("Receivers would get a permanent SPF error for ${IP}. Fix the record first.") ;;
    esac
  elif [[ -n $IP ]]; then
    verdict="Result for ${IP}: not evaluated (this script evaluates IPv4 only; use --api for IPv6)"
  fi

  ((points < 0)) && points=0
  if [[ $status == pass ]]; then
    summary="One valid record, ${SPF_LOOKUPS} of 10 DNS lookups."
  elif ((SPF_LOOKUPS > 10)); then
    summary="The record needs more DNS lookups than receivers allow."
  else
    summary="One record found, with something to fix."
  fi
  section "$status" "SPF" "$summary" "$points" 20
  detail "DNS lookups: ${SPF_LOOKUPS} of 10"
  local ends="no all mechanism (neutral)"
  if [[ -n $all ]]; then
    ends="${all}all"
  elif [[ $rec == *redirect=* ]]; then
    ends="redirect=${rec##*redirect=}"
    ends=${ends%% *}
  fi
  detail "Ends with: ${ends}"
  [[ -n $verdict ]] && detail "$verdict"
  record "$rec"
  local f
  for f in "${fixes[@]+"${fixes[@]}"}"; do fix "$f"; done
}

# ----------------------------------------------------------------------------
# DKIM
# ----------------------------------------------------------------------------
dkim_bits() {
  local p=$1 bytes bits
  if command -v openssl >/dev/null 2>&1; then
    bits=$(printf '%s' "$p" | openssl base64 -d -A 2>/dev/null | openssl pkey -pubin -inform DER -noout -text 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit).*/\1/p' | head -n 1)
    [[ -n $bits ]] && { echo "$bits"; return; }
  fi
  # Estimate from the key's encoded size: 1024-bit keys are about 162 bytes, 2048-bit 294, 4096-bit 550.
  bytes=$((${#p} * 3 / 4))
  if ((bytes >= 520)); then echo 4096
  elif ((bytes >= 280)); then echo 2048
  elif ((bytes >= 150)); then echo 1024
  else echo 512
  fi
}

check_dkim() {
  local sel rec p k found=0 usable=0 best=0 revoked=0 lines=() recs=() tried="" s count=0 common=() failures=0
  for s in $SELECTORS $COMMON_SELECTORS; do
    [[ " $tried " == *" $s "* ]] && continue
    tried+=" $s"
    count=$((count + 1))
  done
  read -r -a common <<<"$COMMON_SELECTORS"
  for sel in $tried; do
    if ! rec=$(dns TXT "${sel}._domainkey.${DOMAIN}"); then
      failures=$((failures + 1))
      continue
    fi
    rec=$(printf '%s\n' "$rec" | grep -iE '(^|;) *(v=DKIM1|p=)' | head -n 1)
    [[ -n $rec ]] || continue
    found=$((found + 1))
    p=$(printf ';%s' "$rec" | tr -d ' ' | sed -n 's/.*;p=\([^;]*\).*/\1/p')
    k=$(printf ';%s' "$rec" | tr -d ' ' | sed -n 's/.*;k=\([^;]*\).*/\1/p')
    k=$(lower "${k:-rsa}")
    if [[ -z $p ]]; then
      revoked=$((revoked + 1))
      lines+=("Selector ${sel}: revoked (empty key)")
    elif [[ $k == ed25519 ]]; then
      usable=$((usable + 1)); best=4096
      lines+=("Selector ${sel}: Ed25519 key")
    else
      usable=$((usable + 1))
      local bits
      bits=$(dkim_bits "$p")
      ((bits > best)) && best=$bits
      lines+=("Selector ${sel}: ${bits}-bit RSA key")
    fi
    recs+=("${sel}._domainkey.${DOMAIN} TXT \"$(printf '%s' "$rec" | sed -E 's#(p=[A-Za-z0-9+/]{24})[A-Za-z0-9+/=]{16,}#\1...#')\"")
  done
  if ((usable == 0)); then
    if ((revoked == 0 && failures * 2 > count)); then
      section info "DKIM" "Could not check: most DNS lookups failed. Try again, or use another resolver." 0 0
      return
    fi
    if ((revoked > 2 && revoked == count)); then
      section warn "DKIM" "Every selector answers with an empty key: this domain says it does not send signed mail." 0 20
      fix "If you send mail from this domain, publish your real DKIM key under its own selector, and remove the wildcard."
    elif ((revoked > 0)); then
      section warn "DKIM" "Only revoked DKIM keys found." 0 20
      local l; for l in "${lines[@]}"; do detail "$l"; done
      fix "Publish the key your mail server or provider signs with. An empty p= means the key was withdrawn."
    elif [[ -n $SELECTORS ]]; then
      section fail "DKIM" "No DKIM key under ${SELECTORS# }, or the common selectors we also tried." 0 20
      fix "Check the selector: it is the s= value in the DKIM-Signature header of a mail you sent. If you do not sign mail yet, turn on DKIM in your mail server (OpenDKIM for Postfix) or at your provider."
    else
      section warn "DKIM" "No DKIM key under the ${#common[@]} common selectors tried. That is not proof you have none." 0 20
      detail "Selectors tried:${tried}"
      fix "DKIM keys live under a name (the selector) that only your sender knows. Find it in a mail you sent: the s= value in its DKIM-Signature header, then run again with --selector NAME. If you do not sign mail yet, turn on DKIM in your mail server (OpenDKIM for Postfix) or at your provider."
    fi
    return
  fi
  local points=20 status=pass msg=()
  if ((best < 1024)); then
    points=4; status=fail; msg+=("Receivers ignore DKIM keys shorter than 1024 bits. Create a new 2048-bit key and publish it.")
  elif ((best < 2048)); then
    points=15; status=warn; msg+=("A 1024-bit key still works, but 2048 bits is the current recommendation. Rotate to a 2048-bit key when you can.")
  fi
  section "$status" "DKIM" "DKIM key found (${usable} selector(s))." "$points" 20
  local l; for l in "${lines[@]}"; do detail "$l"; done
  for l in "${recs[@]}"; do record "$l"; done
  for l in "${msg[@]+"${msg[@]}"}"; do fix "$l"; done
}

# ----------------------------------------------------------------------------
# DMARC
# ----------------------------------------------------------------------------
check_dmarc() {
  local d=$DOMAIN rec="" at="" count tags p sp pct rua
  local tries=0
  while [[ $d == *.* ]] && ((tries < 4)); do
    if ! rec=$(dns TXT "_dmarc.${d}"); then
      section info "DMARC" "Could not check: the DNS lookup failed. Try again, or use another resolver." 0 0
      return
    fi
    rec=$(printf '%s\n' "$rec" | grep -E '^v=DMARC1( *;|$)')
    if [[ -n $rec ]]; then at=$d; break; fi
    tries=$((tries + 1))
    d=${d#*.}
    [[ $d == *.* ]] || break
  done
  if [[ -z $rec ]]; then
    section fail "DMARC" "No DMARC record: receivers do not know what to do with mail that fails SPF and DKIM." 0 20
    fix "Publish a TXT record at _dmarc.${DOMAIN}. Start with: v=DMARC1; p=none; rua=mailto:dmarc@${DOMAIN}. Read the reports for a few weeks, then move to p=quarantine and later p=reject. Gmail and Yahoo require DMARC from bulk senders."
    return
  fi
  count=$(printf '%s\n' "$rec" | grep -c '^')
  if ((count > 1)); then
    section fail "DMARC" "${count} DMARC records: receivers ignore them all." 2 20
    record "$rec"
    fix "Keep exactly one TXT record starting with v=DMARC1 at _dmarc, and delete the others."
    return
  fi
  tags=$(printf '%s' "$rec" | tr -d ' ' | tr ';' '\n')
  p=$(lower "$(printf '%s\n' "$tags" | sed -n 's/^p=//p' | head -n 1)")
  sp=$(lower "$(printf '%s\n' "$tags" | sed -n 's/^sp=//p' | head -n 1)")
  pct=$(printf '%s\n' "$tags" | sed -n 's/^pct=//p' | head -n 1)
  rua=$(printf '%s\n' "$tags" | sed -n 's/^rua=//p' | head -n 1)
  local points=20 status=pass msg=() tips=()
  case $p in
    reject) ;;
    quarantine) points=17; status=warn; msg+=("p=quarantine sends failing mail to spam. When your reports show only your own senders passing, consider p=reject.") ;;
    none) points=10; status=warn; msg+=("p=none only monitors: mail that fails is still delivered, so others can send as you. Once your reports look clean, move to p=quarantine.") ;;
    *) points=6; status=fail; msg+=("The record has no valid p= policy. Use p=none, p=quarantine or p=reject.") ;;
  esac
  if [[ -n $pct && $pct != 100 && $p != none ]]; then
    points=$((points - 2)); [[ $status == pass ]] && status=warn
    msg+=("pct=${pct} applies the policy to only part of the failing mail. Raise it to 100 when you are ready.")
  fi
  [[ -z $rua ]] && tips+=("Add rua=mailto:dmarc@${DOMAIN} to get daily reports of who sends mail as your domain.")
  local where=""
  [[ $at != "$DOMAIN" ]] && where=", inherited from ${at}"
  section "$status" "DMARC" "Policy ${p:-missing}${where}." "$points" 20
  detail "Policy: ${p:-missing}${sp:+   Subdomains: ${sp}}${pct:+   pct: ${pct}}"
  detail "Reports (rua): ${rua:-none}"
  record "_dmarc.${at} TXT \"${rec}\""
  local l
  for l in "${msg[@]+"${msg[@]}"}" "${tips[@]+"${tips[@]}"}"; do fix "$l"; done
}

# ----------------------------------------------------------------------------
# Reverse DNS (PTR)
# ----------------------------------------------------------------------------
check_ptr() {
  local names name fwd confirmed="" first="" lines=()
  local velo="On a VeloRDP server with a dedicated IPv4, request it with Set PTR on the Network tab; the host name must resolve to the address first."
  if ! names=$(dns PTR "$IP"); then
    section info "Reverse DNS (PTR)" "Could not check: the DNS lookup failed. Try again, or use another resolver." 0 0
    return
  fi
  names=$(printf '%s\n' "$names" | grep -v '^$' | head -n 3)
  if [[ -z $names ]]; then
    section fail "Reverse DNS (PTR)" "${IP} has no reverse DNS name." 0 10
    fix "Many mail services refuse mail from an address without reverse DNS. Ask whoever provides the address to set a PTR such as mail.${DOMAIN}, and give that name an A record pointing to ${IP}. ${velo}"
    return
  fi
  while read -r name; do
    [[ -n $name ]] || continue
    name=${name%.}
    [[ -n $first ]] || first=$name
    if is_ipv6 "$IP"; then fwd=$(dns AAAA "$name"); else fwd=$(dns A "$name"); fi
    lines+=("${name}: resolves to $(printf '%s' "${fwd:-nothing}" | tr '\n' ' ')")
    if printf '%s\n' "$fwd" | grep -qixF "$IP"; then confirmed=$name; fi
  done <<<"$names"
  if [[ -z $confirmed ]]; then
    section warn "Reverse DNS (PTR)" "${IP} points to ${first}, which does not point back." 4 10
  else
    local generic=0 a b c d
    if is_ipv4 "$IP"; then
      IFS=. read -r a b c d <<<"$IP"
      case $confirmed in *"$a-$b-$c-$d"* | *"$d-$c-$b-$a"* | *"$a.$b.$c.$d"* | *"$d.$c.$b.$a"*) generic=1 ;; esac
    fi
    if ((generic == 1)); then
      section warn "Reverse DNS (PTR)" "${IP} points to ${confirmed}, which points back, but looks like a generic provider name." 6 10
    else
      section pass "Reverse DNS (PTR)" "${IP} points to ${confirmed}, which points back." 10 10
    fi
  fi
  local l; for l in "${lines[@]}"; do detail "$l"; done
  if [[ -z $confirmed ]]; then
    fix "Add an A record for ${first} pointing to ${IP}, so receivers can confirm it."
  elif [[ ${generic:-0} == 1 ]]; then
    fix "Some receivers distrust generic names; set your own, such as mail.${DOMAIN}. ${velo}"
  fi
}

# ----------------------------------------------------------------------------
# Blocklists (DNSBL)
# ----------------------------------------------------------------------------
check_dnsbl() {
  if ! is_ipv4 "$IP"; then
    section info "Blocklists" "The blocklists checked here cover IPv4 addresses, so this IPv6 address was not checked." 0 0
    return
  fi
  local rev zone probe answer listed=0 answered=0 lines=() names=""
  rev=$(reverse_ipv4 "$IP")
  for zone in $DNSBL_ZONES; do
    # RFC 5782 test entry: a working list always lists 127.0.0.2.
    if ! probe=$(dns A "2.0.0.127.${zone}"); then
      lines+=("${zone}: not checked (the lookup failed)")
      continue
    fi
    probe=$(printf '%s\n' "$probe" | head -n 1)
    if [[ $probe == 127.255.255.* ]]; then
      lines+=("${zone}: not checked (the list refused the query; Spamhaus refuses public resolvers)")
      continue
    elif [[ $probe != 127.* ]]; then
      lines+=("${zone}: not checked (the list did not answer its test entry)")
      continue
    fi
    if ! answer=$(dns A "${rev}.${zone}"); then
      lines+=("${zone}: not checked (the lookup failed)")
      continue
    fi
    answer=$(printf '%s\n' "$answer" | grep -v '^$' | sort | tr '\n' ' ')
    answer=${answer% }
    # Spamhaus PBL (127.0.0.10/11) marks address ranges not meant to send mail directly: a policy, not abuse.
    if [[ $zone == *spamhaus.org ]]; then
      answer=$(tr ' ' '\n' <<<"$answer" | grep -vE '^127\.0\.0\.1[01]$' | tr '\n' ' ')
      answer=${answer% }
    fi
    if [[ -z $answer ]]; then
      answered=$((answered + 1))
      lines+=("${zone}: not listed")
    elif [[ $answer == 127.255.255.* ]]; then
      lines+=("${zone}: not checked (refused: ${answer})")
    elif [[ $answer =~ ^127\. ]]; then
      answered=$((answered + 1)); listed=$((listed + 1)); names+=" ${zone}"
      lines+=("${zone}: LISTED (${answer})")
    else
      lines+=("${zone}: not checked (unexpected answer ${answer})")
    fi
  done
  if ((answered == 0)); then
    section info "Blocklists" "Could not check: the blocklists did not answer." 0 0
  elif ((listed == 0)); then
    section pass "Blocklists" "${IP} is on none of the ${answered} lists that answered." 15 15
  else
    local pts=$((15 - 8 * listed)); ((pts < 0)) && pts=0
    section fail "Blocklists" "${IP} is listed on${names}." "$pts" 15
  fi
  local l; for l in "${lines[@]}"; do detail "$l"; done
  if ((listed > 0)); then
    fix "Find and stop the cause first: a hacked account or website, an open relay, or a script sending mail. Then ask the list to remove the address on its own website. Most lists also drop an entry by themselves some time after the problem stops."
  fi
}

# ----------------------------------------------------------------------------
# --api: the hosted checker
# ----------------------------------------------------------------------------
api_check() {
  local url body format=text s
  [[ ${JSON:-0} == 1 ]] && format=json
  url="${API}?domain=${DOMAIN}&format=${format}"
  [[ -n $IP ]] && url+="&ip=${IP}"
  for s in $SELECTORS; do url+="&selector=${s}"; done
  if command -v curl >/dev/null 2>&1; then
    body=$(curl -sS --max-time 40 -A "$UA" "$url")
  elif command -v wget >/dev/null 2>&1; then
    if wget --help 2>&1 | grep -q BusyBox; then
      body=$(wget -q -T 40 -U "$UA" -O - "$url")
    else
      body=$(wget -q --timeout=40 --tries=1 --content-on-error -U "$UA" -O - "$url")
    fi
  else
    err "--api needs curl or wget."
    exit 3
  fi
  if [[ -z $body ]]; then
    err "could not reach the checker at ${API}. Check your internet connection, or run without --api."
    exit 3
  fi
  printf '%s\n' "$body"
  if [[ $format == json ]]; then
    [[ $body == *'"ok":true'* ]] || exit 3
    [[ $body == *'"status":"fail"'* ]] && exit 1
  else
    [[ $body == *"Score:"* ]] || exit 3
    [[ $body == *"[FAIL]"* ]] && exit 1
  fi
  exit 0
}

# ----------------------------------------------------------------------------
# Arguments
# ----------------------------------------------------------------------------
DOMAIN=""
IP=""
SELECTORS=""
USE_API=0
JSON=0
while (($# > 0)); do
  case $1 in
    -h | --help) usage; exit 0 ;;
    -V | --version) printf 'email-check.sh %s\n' "$VERSION"; exit 0 ;;
    -i | --ip)
      (($# >= 2)) || { err "$1 needs an IP address (or \"auto\")"; exit 2; }
      IP=$2; shift ;;
    --ip=*) IP=${1#*=} ;;
    -s | --selector)
      (($# >= 2)) || { err "$1 needs a selector name, such as s1"; exit 2; }
      SELECTORS+=" ${2//,/ }"; shift ;;
    --selector=*) s=${1#*=}; SELECTORS+=" ${s//,/ }" ;;
    --api) USE_API=1 ;;
    --json) JSON=1 ;;
    -*) err "unknown option $1 (see --help)"; exit 2 ;;
    *)
      [[ -z $DOMAIN ]] || { err "one domain at a time (got \"$DOMAIN\" and \"$1\")"; exit 2; }
      DOMAIN=$1 ;;
  esac
  shift
done

# The domain as typed: "you@Example.com", "https://example.com/x" -> example.com
DOMAIN=$(lower "$DOMAIN")
DOMAIN=${DOMAIN#*://}
DOMAIN=${DOMAIN%%/*}
DOMAIN=${DOMAIN##*@}
DOMAIN=${DOMAIN%.}
if [[ -z $DOMAIN ]]; then
  usage >&2
  exit 2
fi
if ! [[ $DOMAIN =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]]; then
  err "\"$DOMAIN\" does not look like a domain (for example: example.com). Internationalised names: use the xn-- form."
  exit 2
fi
for s in $SELECTORS; do
  [[ $s =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]] || { err "\"$s\" is not a DKIM selector (the s= value of a DKIM-Signature, such as s1)"; exit 2; }
done
SELECTORS=$(lower "$SELECTORS")

if [[ $IP == auto ]]; then
  IP=""
  if [[ $DNS_TOOL == dig ]]; then
    IP=$(dig +time=3 +tries=1 +short myip.opendns.com A @resolver1.opendns.com 2>/dev/null | grep -E '^[0-9.]+$' | head -n 1)
  fi
  if [[ -z $IP ]] && command -v curl >/dev/null 2>&1; then
    IP=$(curl -4 -sS --max-time 10 -A "$UA" https://velordp.cloud/ip 2>/dev/null | tr -d '[:space:]')
  fi
  is_ipv4 "${IP:-x}" || { err "could not find this machine's public IPv4. Pass it with --ip 203.0.113.7"; exit 3; }
fi
if [[ -n $IP ]] && ! is_ipv4 "$IP" && ! is_ipv6 "$IP"; then
  err "\"$IP\" is not an IP address. Use the address your server sends from, such as 203.0.113.7."
  exit 2
fi

((USE_API == 1)) && api_check
if ((JSON == 1)); then
  err "--json needs --api (the local check prints text)."
  exit 2
fi
if [[ -z $DNS_TOOL ]]; then
  err "needs dig or host. Install it: sudo apt install dnsutils (Debian/Ubuntu), sudo dnf install bind-utils (Fedora/RHEL), apk add bind-tools (Alpine). Or run with --api."
  exit 3
fi

printf '%sEmail deliverability check%s  %s%s\n' "$C_BOLD" "$C_OFF" "$DOMAIN" "${IP:+  (sending IP ${IP})}"
printf '%sRuns %s on this machine. Hosted version: https://velordp.cloud/tools/email-check%s\n' "$C_DIM" "$DNS_TOOL" "$C_OFF"

if [[ $(rcode SOA "$DOMAIN") == NXDOMAIN ]]; then
  section fail "Domain" "${DOMAIN} does not exist in DNS." 0 15
  fix "Check the spelling. If the domain is new, its name servers may not be set up yet."
  printf '\n%sScore: 0/100 (Poor)%s\n' "$C_BOLD" "$C_OFF"
  printf '%sFree tool by VeloRDP, Linux VPS in Amsterdam: https://velordp.cloud%s\n' "$C_DIM" "$C_OFF"
  exit 1
fi

check_mx
check_spf
check_dkim
check_dmarc
if [[ -n $IP ]]; then
  check_ptr
  check_dnsbl
fi

score=0
((SCORE_MAX > 0)) && score=$(((SCORE * 100 + SCORE_MAX / 2) / SCORE_MAX))
if ((score >= 85)); then grade="${C_GREEN}Good${C_OFF}"
elif ((score >= 60)); then grade="${C_YELLOW}Needs work${C_OFF}"
else grade="${C_RED}Poor${C_OFF}"
fi
printf '\n%sScore: %s/100%s (%s)\n' "$C_BOLD" "$score" "$C_OFF" "$grade"
[[ -z $IP ]] && printf '%sAdd --ip <your server IP> (or --ip auto) to also check reverse DNS and blocklists.%s\n' "$C_DIM" "$C_OFF"
printf '%sFree tool by VeloRDP, Linux VPS in Amsterdam: https://velordp.cloud%s\n' "$C_DIM" "$C_OFF"
exit "$FAILED"
