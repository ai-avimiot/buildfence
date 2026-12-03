#!/bin/bash
# teardown.sh — Native proxy firewall teardown for GitHub Actions runners.
#
# Stops the mitmproxy background process and DNS server, generates
# reports from the connection log, writes the GitHub Job Summary,
# and cleans up.
set -euo pipefail

# ---------------------------------------------------------------------------
# Read state setup.sh recorded
# ---------------------------------------------------------------------------
# Any step can rewrite GITHUB_ENV, so the root-owned copy wins; the NFW_*
# environment is the fallback for a setup that never wrote one.
PW_SETTINGS_FILE="/opt/buildfence/run/settings.env"
if [ -f "${PW_SETTINGS_FILE}" ] && [ ! -L "${PW_SETTINGS_FILE}" ] \
    && [ "$(stat -c %u "${PW_SETTINGS_FILE}" 2>/dev/null)" = "0" ]; then
    while IFS= read -r _setting; do
        [[ "${_setting}" =~ ^NFW_[A-Z0-9_]+= ]] || continue
        export "${_setting?}"
    done < "${PW_SETTINGS_FILE}"
fi
PROXY_PID="${NFW_PROXY_PID:-}"
DNS_ENABLED="${NFW_DNS_ENABLED:-false}"
LOG_DIR="${NFW_LOG_DIR:-/tmp/monitor-logs}"
CA_DIR="${NFW_CA_DIR:-/tmp/nfw-ca}"
MODE="${NFW_MODE:-monitor}"
POLICY_FILE="${NFW_POLICY_FILE:-}"
ACTION_PATH="${NFW_ACTION_PATH:-${INPUT_ACTION_PATH:-.}}"
TRANSPARENT="${NFW_TRANSPARENT:-false}"
# A conntrack LOG rule may be live even when not transparent: the
# tls-intercept=false path logs connections without a proxy or a redirect.
CONN_LOGGING="${NFW_CONN_LOGGING:-${TRANSPARENT}}"
FAIL_ON_BLOCK="${NFW_FAIL_ON_BLOCK:-true}"
PROXY_PORT="${NFW_PROXY_PORT:-8080}"
FORWARD_LOG="${NFW_FORWARD_LOG:-false}"
IP6TABLES="${NFW_IP6TABLES:-false}"
PROXY_CT_ZONE="${NFW_PROXY_CT_ZONE:-false}"
BLINDSPOT_IPV6="${NFW_BLINDSPOT_IPV6:-false}"
BLINDSPOT_DOCKER="${NFW_BLINDSPOT_DOCKER:-false}"
CONTAINER_EGRESS="${NFW_CONTAINER_EGRESS:-off}"
CTR_RULES="${NFW_CTR_RULES:-false}"
CONTAINER_DNS_PORT="${NFW_CONTAINER_DNS_PORT:-15353}"
CTR_DOCKER_USER_CREATED="${NFW_CTR_DOCKER_USER_CREATED:-false}"
CTR_FWD_JUMP="${NFW_CTR_FWD_JUMP:-false}"
CTR6_RULES="${NFW_CTR6_RULES:-false}"
CTR6_DOCKER_USER_CREATED="${NFW_CTR6_DOCKER_USER_CREATED:-false}"
CTR6_FWD_JUMP="${NFW_CTR6_FWD_JUMP:-false}"
INPUT_GUARD="${NFW_INPUT_GUARD:-false}"
ATTRIBUTION_MODE="${NFW_ATTRIBUTION_MODE:-off}"
IP_ENRICHMENT="${NFW_IP_ENRICHMENT:-false}"
ATTRIBUTION_SOCKET="${NFW_ATTRIBUTION_SOCKET:-/tmp/nfw-attribution.sock}"
ATTRIBUTION_EVENTS="${NFW_ATTRIBUTION_EVENTS:-/tmp/nfw-attribution-events.jsonl}"
ATTRIBUTION_PID_FILE="${NFW_ATTRIBUTION_PID_FILE:-/tmp/nfw-attribution.pid}"
BASELINE_ENABLED="${NFW_BASELINE_ENABLED:-false}"
BASELINE_FILE="${NFW_BASELINE_FILE:-}"
BASELINE_LABEL="${NFW_BASELINE_LABEL:-}"
FAIL_ON_NEW_DESTINATION="${NFW_FAIL_ON_NEW_DESTINATION:-false}"
STEP_ATTRIBUTION="${NFW_STEP_ATTRIBUTION:-true}"

# The project root is one level up from native-proxy/
PROJECT_ROOT="$(dirname "${ACTION_PATH}")"
REPORT_DIR="/tmp/report"

# disable-sudo: the runner user has no sudo left, so nothing that needs root
# can run here. Enforcement stays on until the hosted VM is discarded, and the
# rule check goes through the one root helper setup left behind. Keyed off a
# root-owned marker because GITHUB_ENV is writable by every step.
SUDO_LOCKED="false"
if [ -e /opt/buildfence/run/sudo-lockdown ]; then
    SUDO_LOCKED="true"
fi
# --boundary-only: that helper's entry point, run as root. Stops after 0.1.
BOUNDARY_ONLY="false"
if [ "${1:-}" = "--boundary-only" ]; then
    BOUNDARY_ONLY="true"
fi
BOUNDARY_VIA_HELPER="false"
if [ "${SUDO_LOCKED}" = "true" ] && [ "${BOUNDARY_ONLY}" != "true" ]; then
    BOUNDARY_VIA_HELPER="true"
fi
BOUNDARY_HELPER="/opt/buildfence/bin/pw-boundary-check"

# Takes the helper's findings as they are, except the DNS server: the block
# after the checks adds that one from this run's own liveness probe.
boundary_from_helper() {
    local out line verdict=""
    BOUNDARY_INTACT="true"
    if ! out="$(sudo -n "${BOUNDARY_HELPER}" < /dev/null 2>&1)"; then
        BOUNDARY_MISSING="${BOUNDARY_MISSING}root boundary check ${BOUNDARY_HELPER} could not run"$'\n'
        return 0
    fi
    while IFS= read -r line; do
        case "${line}" in
            "verdict: "*) verdict="${line#verdict: }" ;;
            "missing: process: dns_server.py"*) ;;
            "missing: "*) BOUNDARY_MISSING="${BOUNDARY_MISSING}${line#missing: }"$'\n' ;;
        esac
    done <<< "${out}"
    case "${verdict}" in
        true|false) ;;
        unchecked) BOUNDARY_INTACT="unchecked" ;;
        *) BOUNDARY_MISSING="${BOUNDARY_MISSING}root boundary check returned no verdict"$'\n' ;;
    esac
}

# ---------------------------------------------------------------------------
# Host state (self-hosted / ARC runners outlive the job)
# ---------------------------------------------------------------------------
# The root-owned runtime copy, when setup got that far: the checkout belongs to
# the runner user and this runs as root.
# Not in --boundary-only: that runs as root from the workspace, and must not
# source anything from it or restore the host on exit.
PW_RESTORED="false"
if [ "${BOUNDARY_ONLY}" != "true" ]; then
    if [ -f /opt/buildfence/native-proxy/host_state.py ]; then
        PW_HOST_STATE_PY="/opt/buildfence/native-proxy/host_state.py"
    fi
    # shellcheck source=native-proxy/host_state.sh
    source "${ACTION_PATH}/host_state.sh"
fi
# Under disable-sudo (GitHub-hosted only) the host is discarded, not restored.
if [ "${BOUNDARY_ONLY}" != "true" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    pw_ensure_sudo
    # Setup refused to start because another runner on this host is mid-job:
    # everything below would tear down that job's firewall, not ours.
    if pw_foreign_session; then
        echo "::warning title=BuildFence self-hosted::runner '$(pw_baseline_get OWNER)' has a live BuildFence session on this host; this job's setup did not run, so teardown leaves the host alone."
        exit 0
    fi
    # Whatever path teardown exits by, the next job on this runner starts clean.
    pw_restore_on_exit() {
        local rc=$?
        if [ "${PW_RESTORED}" != "true" ]; then
            pw_restore_host
        fi
        exit "${rc}"
    }
    trap pw_restore_on_exit EXIT
fi

# ---------------------------------------------------------------------------
# 0. Capture intercept health while the processes are still (maybe) alive
# ---------------------------------------------------------------------------
# Recorded before anything is stopped so the report can distinguish "clean
# run with no traffic" from "the intercept died and monitored nothing".
PROXY_ALIVE_AT_TEARDOWN="no"
if pgrep -f "mitmdump" > /dev/null 2>&1; then
    PROXY_ALIVE_AT_TEARDOWN="yes"
fi
DNS_ALIVE_AT_TEARDOWN="disabled"
if [ "${DNS_ENABLED}" = "true" ]; then
    DNS_ALIVE_AT_TEARDOWN="no"
    if pgrep -f "dns_server.py" > /dev/null 2>&1; then
        DNS_ALIVE_AT_TEARDOWN="yes"
    fi
fi

# ---------------------------------------------------------------------------
# 0.1. Boundary integrity — did every rule setup installed survive the job?
# ---------------------------------------------------------------------------
# A step with sudo can flush or delete a rule mid-job; nothing else would ever
# notice. Must run before section 1.5 removes the rules. Every `-A` in setup.sh
# has to appear here (tests/test_iptables_rule_symmetry.py enforces it).
TLS_INTERCEPT="${NFW_TLS_INTERCEPT:-true}"
BOUNDARY_INTACT="unchecked"
BOUNDARY_MISSING=""
boundary_has() {
    sudo "$@" > /dev/null 2>&1 || BOUNDARY_MISSING="${BOUNDARY_MISSING}$*"$'\n'
}
if [ "${BOUNDARY_VIA_HELPER:-false}" = "true" ]; then
    boundary_from_helper
elif [ "${TRANSPARENT}" = "true" ]; then
    boundary_has iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 443 -j REDIRECT --to-port "${PROXY_PORT}"
    boundary_has iptables -t nat -C OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 80 -j REDIRECT --to-port "${PROXY_PORT}"
    boundary_has iptables -C OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid
    if [ "${MODE}" = "enforce" ]; then
        boundary_has iptables -C OUTPUT -p udp --dport 443 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable
        boundary_has iptables -C OUTPUT -p tcp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with tcp-reset
        boundary_has iptables -C OUTPUT -p udp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable
        if [ "${DNS_ENABLED}" = "true" ]; then
            boundary_has iptables -C OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
            boundary_has iptables -C OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
        fi
    fi
    if [ "${PROXY_CT_ZONE}" = "true" ]; then
        boundary_has iptables -t raw -C OUTPUT -p tcp -m owner --uid-owner buildfenceuser -j CT --zone-orig 7770
    fi
    if [ "${FORWARD_LOG}" = "true" ]; then
        boundary_has iptables -C FORWARD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-FWD: "
    fi
    if [ "${CTR_RULES:-false}" = "true" ]; then
        if [ "${DNS_ENABLED}" = "true" ]; then
            boundary_has iptables -t nat -C BUILDFENCE-CTR -p udp --dport 53 -j REDIRECT --to-ports "${CONTAINER_DNS_PORT}"
        fi
        boundary_has iptables -t nat -C BUILDFENCE-CTR -m addrtype --dst-type LOCAL -j RETURN
        boundary_has iptables -t nat -C BUILDFENCE-CTR -d 172.16.0.0/12 -j RETURN
        boundary_has iptables -t nat -C BUILDFENCE-CTR -d 192.168.0.0/16 -j RETURN
        boundary_has iptables -t nat -C BUILDFENCE-CTR -p tcp --dport 443 -j REDIRECT --to-port "${PROXY_PORT}"
        boundary_has iptables -t nat -C BUILDFENCE-CTR -p tcp --dport 80 -j REDIRECT --to-port "${PROXY_PORT}"
        boundary_has iptables -t nat -C PREROUTING -i docker0 -j BUILDFENCE-CTR
        boundary_has iptables -t nat -C PREROUTING -i br-+ -j BUILDFENCE-CTR
        boundary_has iptables -C BUILDFENCE-CTR-FWD -o docker0 -j RETURN
        boundary_has iptables -C BUILDFENCE-CTR-FWD -o br-+ -j RETURN
        boundary_has iptables -C BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "
        if [ "${MODE}" = "enforce" ]; then
            boundary_has iptables -C BUILDFENCE-CTR-ENF -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset
            boundary_has iptables -C BUILDFENCE-CTR-ENF -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
            boundary_has iptables -C BUILDFENCE-CTR-ENF -p tcp --dport 853 -j REJECT --reject-with tcp-reset
            boundary_has iptables -C BUILDFENCE-CTR-ENF -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable
            if [ "${DNS_ENABLED}" = "true" ]; then
                boundary_has iptables -C BUILDFENCE-CTR-ENF -p tcp --dport 53 -j REJECT --reject-with tcp-reset
            fi
            boundary_has iptables -C BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF
            boundary_has iptables -C BUILDFENCE-CTR-FWD -i br-+ -g BUILDFENCE-CTR-ENF
            boundary_has iptables -C BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable
        fi
        boundary_has iptables -C DOCKER-USER -j BUILDFENCE-CTR-FWD
        if [ "${NFW_CTR_FWD_JUMP:-false}" = "true" ]; then
            boundary_has iptables -C FORWARD -j DOCKER-USER
        fi
        if [ "${NFW_CTR6_RULES:-false}" = "true" ]; then
            boundary_has ip6tables -C BUILDFENCE-CTR6 -o docker0 -j RETURN
            boundary_has ip6tables -C BUILDFENCE-CTR6 -o br-+ -j RETURN
            boundary_has ip6tables -C BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: "
            if [ "${MODE}" = "enforce" ]; then
                boundary_has ip6tables -C BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited
            fi
            boundary_has ip6tables -C DOCKER-USER -j BUILDFENCE-CTR6
            if [ "${NFW_CTR6_FWD_JUMP:-false}" = "true" ]; then
                boundary_has ip6tables -C FORWARD -j DOCKER-USER
            fi
        fi
        if [ "${NFW_CTR_ZONE_EXEMPT:-false}" = "true" ]; then
            boundary_has iptables -t raw -C OUTPUT -o docker0 -p tcp -m owner --uid-owner buildfenceuser -j RETURN
            boundary_has iptables -t raw -C OUTPUT -o br-+ -p tcp -m owner --uid-owner buildfenceuser -j RETURN
        fi
    fi
    if [ "${NFW_INPUT_GUARD:-false}" = "true" ]; then
        boundary_has iptables -C BUILDFENCE-INPUT -i lo -j RETURN
        if [ "${CTR_RULES:-false}" = "true" ]; then
            boundary_has iptables -C BUILDFENCE-INPUT -i docker0 -j RETURN
            boundary_has iptables -C BUILDFENCE-INPUT -i br-+ -j RETURN
            if [ "${DNS_ENABLED}" = "true" ]; then
                boundary_has iptables -C INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT
            fi
        fi
        boundary_has iptables -C BUILDFENCE-INPUT -j DROP
        boundary_has iptables -C INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT
    fi
    if [ "${IP6TABLES}" = "true" ]; then
        boundary_has ip6tables -C OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid
        if [ "${MODE}" = "enforce" ]; then
            boundary_has ip6tables -C OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser -m multiport --dports 80,443,853 -j REJECT --reject-with tcp-reset
            boundary_has ip6tables -C OUTPUT -p udp -m owner ! --uid-owner buildfenceuser -m multiport --dports 443,853 -j REJECT --reject-with icmp6-port-unreachable
        fi
    fi
    if [ "${PROXY_ALIVE_AT_TEARDOWN}" != "yes" ]; then
        BOUNDARY_MISSING="${BOUNDARY_MISSING}process: mitmdump (proxy)"$'\n'
    fi
    BOUNDARY_INTACT="true"
elif [ "${TLS_INTERCEPT}" != "true" ] && [ "${CONN_LOGGING}" = "true" ]; then
    # Setup adds this LOG rule best-effort here, so only a rule that went in can go missing.
    if [ "${NFW_CONN_LOG4:-true}" = "true" ]; then
        boundary_has iptables -C OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid
    fi
    if [ "${IP6TABLES}" = "true" ]; then
        boundary_has ip6tables -C OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid
    fi
    if [ "${MODE}" = "enforce" ] && [ "${DNS_ENABLED}" = "true" ]; then
        boundary_has iptables -C OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
        boundary_has iptables -C OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
        boundary_has iptables -C OUTPUT -p tcp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset
        boundary_has iptables -C OUTPUT -p udp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable
        if [ "${IP6TABLES}" = "true" ]; then
            boundary_has ip6tables -C OUTPUT -p udp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with icmp6-port-unreachable
            boundary_has ip6tables -C OUTPUT -p tcp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset
        fi
    fi
    BOUNDARY_INTACT="true"
fi
if [ "${BOUNDARY_INTACT}" = "true" ]; then
    if [ "${DNS_ALIVE_AT_TEARDOWN}" = "no" ]; then
        BOUNDARY_MISSING="${BOUNDARY_MISSING}process: dns_server.py (DNS interceptor)"$'\n'
    fi
    if [ -n "${BOUNDARY_MISSING}" ]; then
        BOUNDARY_INTACT="false"
        echo "BuildFence: boundary NOT intact at teardown; missing:"
        printf '%s' "${BOUNDARY_MISSING}" | sed 's/^/  /'
    fi
fi
if [ "${BOUNDARY_ONLY:-false}" = "true" ]; then
    echo "verdict: ${BOUNDARY_INTACT}"
    printf '%s' "${BOUNDARY_MISSING}" | sed 's/^/missing: /'
    exit 0
fi

# ---------------------------------------------------------------------------
# 0.5. Stop fail-fast watcher (if running)
# ---------------------------------------------------------------------------
if [ -n "${NFW_FAILFAST_PID:-}" ] && kill -0 "${NFW_FAILFAST_PID}" 2>/dev/null; then
    kill -TERM "${NFW_FAILFAST_PID}" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 1. Stop proxy process
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Stop proxy"
# In transparent mode the tracked PID is a root-owned sudo wrapper: liveness
# must use ps (kill -0 gets EPERM and reads as "already exited") and the
# signal must be sent with sudo (an unprivileged kill fails silently).
proxy_kill() {
    if [ "${TRANSPARENT}" = "true" ]; then
        sudo kill "$@" 2>/dev/null
    else
        kill "$@" 2>/dev/null
    fi
}
if [ "${SUDO_LOCKED}" = "true" ]; then
    echo "Sudo lockdown: the proxy keeps running until the runner is discarded"
elif [ -n "${PROXY_PID}" ] && ps -p "${PROXY_PID}" > /dev/null 2>&1; then
    echo "Stopping proxy (PID ${PROXY_PID})..."
    proxy_kill -TERM "${PROXY_PID}" || true

    for i in $(seq 1 10); do
        if ! ps -p "${PROXY_PID}" > /dev/null 2>&1; then
            echo "Proxy stopped gracefully"
            break
        fi
        if [ "$i" -eq 10 ]; then
            echo "Proxy did not stop gracefully, sending SIGKILL"
            proxy_kill -9 "${PROXY_PID}" || true
        fi
        sleep 0.5
    done
else
    echo "Warning: Proxy PID not found or already exited"
fi
# The sudo wrapper's mitmdump child can outlive the wrapper.
if [ "${TRANSPARENT}" = "true" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    sudo pkill -f "mitmdump" 2>/dev/null || true
fi
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 1.5. Flush iptables rules (transparent mode only)
# ---------------------------------------------------------------------------
if [ "${SUDO_LOCKED}" = "true" ]; then
    echo "Sudo lockdown: firewall rules and DNS interception stay in place until the runner is discarded"
elif [ "${TRANSPARENT}" = "true" ]; then
    echo "::group::BuildFence: Remove iptables rules"
    PROXY_PORT="${NFW_PROXY_PORT:-8080}"
    sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 443 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || \
    sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner mitmproxyuser --dport 443 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || echo "Warning: Failed to delete NAT rule for port 443"
    sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser --dport 80 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || \
    sudo iptables -t nat -D OUTPUT -p tcp -m owner ! --uid-owner mitmproxyuser --dport 80 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || echo "Warning: Failed to delete NAT rule for port 80"
    sudo iptables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid 2>/dev/null || echo "Warning: Failed to delete LOG rule"
    # Enforce-mode protocol blocks (no-ops if they were never added).
    sudo iptables -D OUTPUT -p udp --dport 443 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -D OUTPUT -p udp --dport 853 -m owner ! --uid-owner buildfenceuser -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    # A DNS reject left installed would break resolution for every later step
    # and every later job sharing the runner, not just BuildFence's own traffic.
    sudo iptables -D OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    if [ "${FORWARD_LOG}" = "true" ]; then
        sudo iptables -D FORWARD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-FWD: " 2>/dev/null || echo "Warning: Failed to delete FORWARD LOG rule"
    fi
    if [ "${PROXY_CT_ZONE}" = "true" ]; then
        sudo iptables -t raw -D OUTPUT -p tcp -m owner --uid-owner buildfenceuser -j CT --zone-orig 7770 2>/dev/null || echo "Warning: Failed to delete the proxy conntrack zone rule"
    fi
    if [ "${INPUT_GUARD}" = "true" ]; then
        sudo iptables -D INPUT -p tcp --dport "${PROXY_PORT}" -j BUILDFENCE-INPUT 2>/dev/null || true
        sudo iptables -D INPUT -p udp --dport "${CONTAINER_DNS_PORT}" -j BUILDFENCE-INPUT 2>/dev/null || true
        sudo iptables -D BUILDFENCE-INPUT -i lo -j RETURN 2>/dev/null || true
        sudo iptables -D BUILDFENCE-INPUT -i docker0 -j RETURN 2>/dev/null || true
        sudo iptables -D BUILDFENCE-INPUT -i br-+ -j RETURN 2>/dev/null || true
        sudo iptables -D BUILDFENCE-INPUT -j DROP 2>/dev/null || true
        sudo iptables -F BUILDFENCE-INPUT 2>/dev/null || true
        sudo iptables -X BUILDFENCE-INPUT 2>/dev/null || echo "Warning: Failed to delete the BUILDFENCE-INPUT chain"
    fi
    if [ "${CTR_RULES}" = "true" ]; then
        # Hooks first, so no packet meets a half-emptied chain.
        sudo iptables -t nat -D PREROUTING -i docker0 -j BUILDFENCE-CTR 2>/dev/null || true
        sudo iptables -t nat -D PREROUTING -i br-+ -j BUILDFENCE-CTR 2>/dev/null || true
        sudo iptables -D DOCKER-USER -j BUILDFENCE-CTR-FWD 2>/dev/null || true
        sudo iptables -t raw -D OUTPUT -o docker0 -p tcp -m owner --uid-owner buildfenceuser -j RETURN 2>/dev/null || true
        sudo iptables -t raw -D OUTPUT -o br-+ -p tcp -m owner --uid-owner buildfenceuser -j RETURN 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -p udp --dport 53 -j REDIRECT --to-ports "${CONTAINER_DNS_PORT}" 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -d 172.16.0.0/12 -j RETURN 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -d 192.168.0.0/16 -j RETURN 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -p tcp --dport 443 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
        sudo iptables -t nat -D BUILDFENCE-CTR -p tcp --dport 80 -j REDIRECT --to-port "${PROXY_PORT}" 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -o docker0 -j RETURN 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -o br-+ -j RETURN 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: " 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -i docker0 -g BUILDFENCE-CTR-ENF 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -i br-+ -g BUILDFENCE-CTR-ENF 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-FWD -m conntrack --ctstate NEW -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-ENF -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-ENF -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-ENF -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-ENF -p udp --dport 853 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
        sudo iptables -D BUILDFENCE-CTR-ENF -p tcp --dport 53 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        # Flush before delete: anything a step appended would otherwise pin the chain.
        sudo iptables -t nat -F BUILDFENCE-CTR 2>/dev/null || true
        sudo iptables -t nat -X BUILDFENCE-CTR 2>/dev/null || echo "Warning: Failed to delete the BUILDFENCE-CTR nat chain"
        sudo iptables -F BUILDFENCE-CTR-FWD 2>/dev/null || true
        sudo iptables -X BUILDFENCE-CTR-FWD 2>/dev/null || echo "Warning: Failed to delete the BUILDFENCE-CTR-FWD chain"
        sudo iptables -F BUILDFENCE-CTR-ENF 2>/dev/null || true
        sudo iptables -X BUILDFENCE-CTR-ENF 2>/dev/null || true
        # Docker deletes and re-inserts its FORWARD jump when it starts, so once
        # its DOCKER chain exists the jump and chain are Docker's, not ours.
        if { [ "${CTR_FWD_JUMP}" = "true" ] || [ "${CTR_DOCKER_USER_CREATED}" = "true" ]; } \
            && ! sudo iptables -n -L DOCKER > /dev/null 2>&1; then
            if [ "${CTR_FWD_JUMP}" = "true" ]; then
                sudo iptables -D FORWARD -j DOCKER-USER 2>/dev/null || true
            fi
            if [ "${CTR_DOCKER_USER_CREATED}" = "true" ]; then
                sudo iptables -X DOCKER-USER 2>/dev/null || true
            fi
        fi
    fi
    if [ "${CTR6_RULES}" = "true" ]; then
        sudo ip6tables -D DOCKER-USER -j BUILDFENCE-CTR6 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -o docker0 -j RETURN 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -o br-+ -j RETURN 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CTR: " 2>/dev/null || true
        sudo ip6tables -D BUILDFENCE-CTR6 -m conntrack --ctstate NEW -j REJECT --reject-with icmp6-adm-prohibited 2>/dev/null || true
        sudo ip6tables -F BUILDFENCE-CTR6 2>/dev/null || true
        sudo ip6tables -X BUILDFENCE-CTR6 2>/dev/null || echo "Warning: Failed to delete the BUILDFENCE-CTR6 ip6tables chain"
    fi
    if { [ "${CTR6_FWD_JUMP}" = "true" ] || [ "${CTR6_DOCKER_USER_CREATED}" = "true" ]; } \
        && ! sudo ip6tables -n -L DOCKER > /dev/null 2>&1; then
        if [ "${CTR6_FWD_JUMP}" = "true" ]; then
            sudo ip6tables -D FORWARD -j DOCKER-USER 2>/dev/null || true
        fi
        if [ "${CTR6_DOCKER_USER_CREATED}" = "true" ]; then
            sudo ip6tables -X DOCKER-USER 2>/dev/null || true
        fi
    fi
    if [ "${IP6TABLES}" = "true" ] && command -v ip6tables &>/dev/null; then
        sudo ip6tables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p tcp -m owner ! --uid-owner buildfenceuser -m multiport --dports 80,443,853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p udp -m owner ! --uid-owner buildfenceuser -m multiport --dports 443,853 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || true
    fi
    echo "iptables rules removed"
    echo "::endgroup::"
elif [ "${CONN_LOGGING}" = "true" ]; then
    # tls-intercept=false: only the plain conntrack LOG rules were added (no
    # redirect, no proxy-user exemption), so only those need removing.
    echo "::group::BuildFence: Remove connection-log rules"
    sudo iptables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN: " --log-uid 2>/dev/null || true
    # Enforce-mode DNS/DoT rejects (no-ops if they were never added).
    sudo iptables -D OUTPUT -p udp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport 53 ! -d 127.0.0.0/8 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -D OUTPUT -p tcp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    sudo iptables -D OUTPUT -p udp --dport 853 -m owner ! --uid-owner 0 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
    if command -v ip6tables &>/dev/null; then
        sudo ip6tables -D OUTPUT -m conntrack --ctstate NEW -j LOG --log-prefix "NFW-CONN6: " --log-uid 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p udp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with icmp6-port-unreachable 2>/dev/null || true
        sudo ip6tables -D OUTPUT -p tcp ! -d ::1/128 -m owner ! --uid-owner 0 -m multiport --dports 53,853 -j REJECT --reject-with tcp-reset 2>/dev/null || true
    fi
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 2. Stop DNS server and restore system DNS
# ---------------------------------------------------------------------------
if [ "${DNS_ENABLED}" = "true" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    echo "::group::BuildFence: Stop DNS server"

    # Kill any remaining DNS processes that didn't exit with the parent.
    sudo pkill -f "dns_server.py" 2>/dev/null || true

    # Restore the resolver recorded before setup took it over; without a
    # baseline, fall back to systemd-resolved as GitHub-hosted runners use.
    if [ -f "${PW_BASELINE}" ]; then
        echo "Restoring the pre-job resolver..."
        pw_restore_dns || echo "Warning: could not fully restore the resolver"
    elif command -v systemctl &>/dev/null; then
        echo "Restoring systemd-resolved..."
        sudo systemctl start systemd-resolved 2>/dev/null || true
    fi
    if command -v nslookup &>/dev/null; then
        # Poll for resolution to come back rather than a flat wait; this is the
        # last teardown step so failing to shave it off is harmless, but the
        # common case returns in well under 0.5s.
        for _ in $(seq 1 10); do
            if nslookup example.com &>/dev/null; then break; fi
            sleep 0.1
        done
    fi

    echo "DNS server stopped, system DNS restored"
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 3. Ensure connection log exists
# ---------------------------------------------------------------------------
CONN_LOG="${LOG_DIR}/connections.jsonl"
if [ ! -f "${CONN_LOG}" ]; then
    echo "Warning: Connection log not found, creating empty log"
    mkdir -p "${LOG_DIR}"
    touch "${CONN_LOG}"
fi

# ---------------------------------------------------------------------------
# 3.5. Parse iptables connection logs (whenever a LOG rule was live)
# ---------------------------------------------------------------------------
# Runs for transparent mode and for tls-intercept=false, where conntrack is the
# only source of connection data — without this that mode's report would be
# empty of everything the DNS server did not see.
if [ "${CONN_LOGGING}" = "true" ]; then
    echo "::group::BuildFence: Parse iptables connection logs"
    # Only what was logged since setup: on a runner that outlives the job the
    # kernel log also holds every earlier job's lines. Read through sudo
    # because the runner user need not be in the adm group.
    KLOG_PATH="${NFW_KLOG_PATH:-}"
    KLOG_OFFSET="${NFW_KLOG_OFFSET:-0}"
    if [ -z "${KLOG_PATH}" ] && [ -z "${NFW_KLOG_SINCE:-}" ]; then
        KLOG_PATH="/var/log/syslog"
        [ -f "${KLOG_PATH}" ] || KLOG_PATH="/var/log/kern.log"
    fi
    KLOG_EXCERPT="${LOG_DIR}/kernel-conn.log"
    : > "${KLOG_EXCERPT}"
    # Under disable-sudo the runner user reads the log through its adm group.
    KLOG_SUDO=(sudo)
    [ "${SUDO_LOCKED}" = "true" ] && KLOG_SUDO=()
    # journald's kernel transport can't be forged by a job step; a log file
    # can, via logger -t kernel, so the file is only the fallback.
    if [ -n "${NFW_KLOG_SINCE:-}" ] && command -v journalctl &>/dev/null \
            && { [ -d /run/log/journal ] || [ -d /var/log/journal ]; }; then
        { ${KLOG_SUDO[@]+"${KLOG_SUDO[@]}"} journalctl -k --no-pager -o short --since "@${NFW_KLOG_SINCE}" | grep -aE 'NFW-(CONN|CTR): '; } > "${KLOG_EXCERPT}" 2>/dev/null || true
    elif [ -n "${KLOG_PATH}" ] && [ -f "${KLOG_PATH}" ]; then
        KLOG_SIZE="$(${KLOG_SUDO[@]+"${KLOG_SUDO[@]}"} stat -c %s "${KLOG_PATH}" 2>/dev/null || echo 0)"
        # Smaller than at setup: rotated mid-job, so the whole file is new.
        [[ "${KLOG_OFFSET}" =~ ^[0-9]+$ ]] && [ "${KLOG_SIZE}" -ge "${KLOG_OFFSET}" ] || KLOG_OFFSET=0
        { ${KLOG_SUDO[@]+"${KLOG_SUDO[@]}"} tail -c +"$((KLOG_OFFSET + 1))" "${KLOG_PATH}" | grep -aE 'NFW-(CONN|CTR): '; } > "${KLOG_EXCERPT}" 2>/dev/null || true
    elif [ -n "${NFW_KLOG_SINCE:-}" ] && command -v journalctl &>/dev/null; then
        { ${KLOG_SUDO[@]+"${KLOG_SUDO[@]}"} journalctl -k --no-pager -o short --since "@${NFW_KLOG_SINCE}" | grep -aE 'NFW-(CONN|CTR): '; } > "${KLOG_EXCERPT}" 2>/dev/null || true
    fi
    python3 -I -c "
import sys, json, os, fcntl
sys.path.insert(0, '${PROJECT_ROOT}/native-proxy')
from log_parser import parse_nfw_log_file, merge_iptables_entries

ipt_entries = parse_nfw_log_file('${KLOG_EXCERPT}')
print(f'Parsed {len(ipt_entries)} iptables log entries')

try:
    import pwd
    proxy_uid = pwd.getpwnam('buildfenceuser').pw_uid
except (ImportError, KeyError):
    proxy_uid = None

conn_log = '${LOG_DIR}/connections.jsonl'
# Under disable-sudo the proxy and DNS server still append, under this lock.
with open(conn_log, 'a+') as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    f.seek(0)
    existing = []
    try:
        for line in f:
            line = line.strip()
            if line:
                existing.append(json.loads(line))
    except json.JSONDecodeError:
        pass

    merged = merge_iptables_entries(ipt_entries, existing)
    new_entries = merged[len(existing):]
    for entry in new_entries:
        ce = {
            'timestamp': entry.get('timestamp', ''),
            'protocol': entry.get('protocol', 'tcp').lower(),
            'host': entry.get('dst_ip', ''),
            'port': entry.get('dst_port', 0),
            'path': '',
            'method': 'iptables-log',
            'status': 'logged',
            'bytes_transferred': 0,
        }
        # The proxy's own upstream connection: the baseline diff skips it.
        if proxy_uid is not None and entry.get('uid') == proxy_uid:
            ce['proxy_upstream'] = True
        if entry.get('origin'):
            ce['origin'] = entry['origin']
        f.write(json.dumps(ce) + '\n')
if new_entries:
    print(f'Appended {len(new_entries)} new iptables entries to connection log')
else:
    print('No new iptables entries to merge')
" || echo "Warning: Failed to parse iptables logs"
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 3.6. Stop the attribution helper and merge its connect() events
# ---------------------------------------------------------------------------
# Stopped before the merge so the events file is complete and nothing is still
# appending to it. SIGTERM rather than SIGKILL: the helper deletes its audit
# rule on the way out, and a rule left installed outlives the job that added
# it — removal is the contract for touching the audit subsystem at all.
if [ -f "${ATTRIBUTION_PID_FILE}" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    echo "::group::BuildFence: Stop attribution helper"
    sudo kill -TERM "$(cat "${ATTRIBUTION_PID_FILE}")" 2>/dev/null || true
    for _ in $(seq 1 10); do
        pgrep -f "attribution_helper.py" > /dev/null 2>&1 || break
        sleep 0.3
    done
    if pgrep -f "attribution_helper.py" > /dev/null 2>&1; then
        echo "Warning: attribution helper did not exit on SIGTERM — forcing"
        sudo pkill -KILL -f "attribution_helper.py" 2>/dev/null || true
    fi
    sudo rm -f "${ATTRIBUTION_PID_FILE}" 2>/dev/null || true
    echo "::endgroup::"
fi

# Attaches a process name to rows the proxy never saw. The conntrack entries
# merged above carry addresses and a uid but never a process, and under
# tls-intercept=false they are the whole connection log — so without this that
# mode's report can say where traffic went but never what sent it.
if [ -s "${ATTRIBUTION_EVENTS}" ]; then
    echo "::group::BuildFence: Attribute connections"
    python3 -I -c "
import sys, json, fcntl
sys.path.insert(0, '${PROJECT_ROOT}')
from policy.attribution import apply_events

events = []
with open('${ATTRIBUTION_EVENTS}', 'r') as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue

conn_log = '${LOG_DIR}/connections.jsonl'
# Under disable-sudo the proxy and DNS server still append, under this lock:
# a record they wrote between the read and the rewrite would be lost.
with open(conn_log, 'r+') as f:
    fcntl.flock(f, fcntl.LOCK_EX)
    connections = []
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            connections.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    attached = apply_events(connections, events)
    if attached:
        f.seek(0)
        for conn in connections:
            f.write(json.dumps(conn) + '\n')
        f.truncate()
print(f'Attributed {attached} connection(s) from {len(events)} connect() event(s)')
" || echo "Warning: Failed to merge attribution events"
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 4. Generate report
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Generate report"
# Start from an empty directory: post.js uploads it, so anything planted or left
# over from an earlier job would otherwise ship in the artifact.
if [ "${SUDO_LOCKED}" = "true" ]; then
    rm -rf "${REPORT_DIR}"
else
    sudo rm -rf "${REPORT_DIR}"
fi
mkdir -p "${REPORT_DIR}"
# The mode setup exported is the one that ended up in effect, which is not
# always the one that was asked for: a helper that fails to start downgrades
# process to client. Recording it is what separates "nothing to attribute" from
# "attribution was not running".
REPORT_ARGS="--input ${CONN_LOG} --output ${REPORT_DIR} --mode ${MODE:-monitor}"
REPORT_ARGS="${REPORT_ARGS} --attribution-mode ${ATTRIBUTION_MODE}"
if [ "${STEP_ATTRIBUTION}" != "false" ]; then
    REPORT_ARGS="${REPORT_ARGS} --step-attribution"
fi
if [ -n "${NFW_PIPELINE_POLICY:-}" ]; then
    REPORT_ARGS="${REPORT_ARGS} --commit-path ${NFW_PIPELINE_POLICY}"
fi
if [ -n "${POLICY_FILE}" ] && [ -f "${POLICY_FILE}" ]; then
    REPORT_ARGS="${REPORT_ARGS} --policy ${POLICY_FILE}"
fi
if [ "${IP_ENRICHMENT}" = "true" ]; then
    REPORT_ARGS="${REPORT_ARGS} --ip-enrichment"
fi
BASELINE_ARGS=()
if [ "${BASELINE_ENABLED}" = "true" ]; then
    BASELINE_ARGS+=(--baseline-enabled --baseline-label "${BASELINE_LABEL}")
    if [ -n "${BASELINE_FILE}" ]; then
        BASELINE_ARGS+=(--baseline "${BASELINE_FILE}")
    fi
    if [ "${FAIL_ON_NEW_DESTINATION:-false}" = "true" ]; then
        BASELINE_ARGS+=(--fail-on-new)
    fi
fi
REPORT_OK="true"
python3 "${PROJECT_ROOT}/scripts/generate_report.py" ${REPORT_ARGS} ${BASELINE_ARGS[@]+"${BASELINE_ARGS[@]}"} || {
    echo "Warning: Report generation failed"
    REPORT_OK="false"
}
echo "::endgroup::"

# Re-detect a Docker bridge at teardown: a job may have started containers
# after setup ran, so the setup-time flag can miss them. IPv6 egress is stable
# from boot, so its setup-time detection is authoritative.
if [ "${TRANSPARENT}" = "true" ] && [ "${CONTAINER_EGRESS}" = "off" ] && [ "${BLINDSPOT_DOCKER}" != "true" ]; then
    if ip -o link show type bridge 2>/dev/null | grep -qiE 'docker0|br-'; then
        BLINDSPOT_DOCKER="true"
    fi
fi

# ---------------------------------------------------------------------------
# 4.5. Intercept health — make silent breakage distinguishable from a clean run
# ---------------------------------------------------------------------------
# "Total connections: 0" must never read the same for "nothing happened" and
# "the intercept was broken". Writes health.json into the report artifact and
# appends a health section to summary.md (which step 5 puts in the Job
# Summary), plus ::warning:: annotations for anything unhealthy.
echo "::group::BuildFence: Intercept health"
mkdir -p "${REPORT_DIR}"
PW_PROXY_ALIVE="${PROXY_ALIVE_AT_TEARDOWN}" \
PW_DNS_ALIVE="${DNS_ALIVE_AT_TEARDOWN}" \
PW_TRANSPARENT="${TRANSPARENT}" \
PW_CONN_LOG="${CONN_LOG}" \
PW_REPORT_DIR="${REPORT_DIR}" \
PW_BLINDSPOT_IPV6="${BLINDSPOT_IPV6}" \
PW_BLINDSPOT_DOCKER="${BLINDSPOT_DOCKER}" \
PW_CONTAINER_EGRESS="${CONTAINER_EGRESS}" \
PW_BOUNDARY_INTACT="${BOUNDARY_INTACT}" \
PW_BOUNDARY_MISSING="${BOUNDARY_MISSING}" \
PW_SUDO_LOCKDOWN="${SUDO_LOCKED}" \
PW_DOCKER_REACHABLE="$( { [ -r /var/run/docker.sock ] || [ -w /var/run/docker.sock ]; } && echo true || echo false)" \
python3 -I - <<'PYEOF' || echo "Warning: health check failed"
import json
import os

proxy_leg = ipt = dns = 0
try:
    with open(os.environ["PW_CONN_LOG"]) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("method") == "iptables-log":
                ipt += 1
            elif e.get("protocol") == "dns":
                dns += 1
            elif e.get("protocol") in ("http", "https", "tcp"):
                proxy_leg += 1
except OSError:
    pass

proxy_alive = os.environ.get("PW_PROXY_ALIVE", "unknown")
dns_alive = os.environ.get("PW_DNS_ALIVE", "unknown")
transparent = os.environ.get("PW_TRANSPARENT", "") == "true"
blindspot_ipv6 = os.environ.get("PW_BLINDSPOT_IPV6", "") == "true"
blindspot_docker = os.environ.get("PW_BLINDSPOT_DOCKER", "") == "true"
container_egress = os.environ.get("PW_CONTAINER_EGRESS", "off") or "off"
boundary_intact = {"true": True, "false": False}.get(
    os.environ.get("PW_BOUNDARY_INTACT", ""))
boundary_missing = [
    m for m in os.environ.get("PW_BOUNDARY_MISSING", "").splitlines() if m.strip()
]
sudo_lockdown = os.environ.get("PW_SUDO_LOCKDOWN", "") == "true"
docker_reachable = os.environ.get("PW_DOCKER_REACHABLE", "") == "true"

warnings = []
if proxy_alive == "no":
    warnings.append(
        "the proxy process was not running at teardown — part of the job may "
        "have gone unmonitored"
    )
if transparent and proxy_leg == 0 and (ipt > 0 or dns > 0):
    warnings.append(
        "the transparent proxy leg recorded ZERO flows while other legs saw "
        "traffic — HTTP/HTTPS content metadata was NOT captured; this report "
        "is DNS/iptables metadata only"
    )
if dns_alive == "no":
    warnings.append("the BuildFence DNS server was not running at teardown")
if blindspot_ipv6:
    warnings.append(
        "this runner has IPv6 egress; the proxy is IPv4-only, so IPv6 traffic "
        "was logged but not TLS-inspected (rejected in enforce mode)"
    )
if blindspot_docker:
    warnings.append(
        "a Docker bridge was present; egress from containers the job launched "
        "traversed FORWARD and was logged as IP metadata but not TLS-inspected "
        "or policy-enforced (set container-egress: true to cover it)"
    )
if sudo_lockdown and docker_reachable:
    warnings.append(
        "sudo was locked down but the job could still use the Docker socket, "
        "which is root by another name; the lockdown was not complete "
        "(disable-docker: true closes it)"
    )

# Teardown's exit step annotates this one, with the severity the mode calls for.
summary_warnings = list(warnings)
if boundary_intact is False:
    summary_warnings.insert(0,
        "the firewall boundary was NOT intact at teardown — rules or processes "
        "setup installed were gone, so part of the job ran outside it: "
        + "; ".join(boundary_missing)
    )

health = {
    "proxy_alive_at_teardown": proxy_alive,
    "dns_server_alive_at_teardown": dns_alive,
    "proxy_leg_entries": proxy_leg,
    "dns_entries": dns,
    "iptables_only_entries": ipt,
    "blindspot_ipv6_egress": blindspot_ipv6,
    "blindspot_docker_bridge": blindspot_docker,
    "container_egress": container_egress,
    "boundary_intact": boundary_intact,
    "boundary_missing": boundary_missing,
    "sudo_lockdown": sudo_lockdown,
    "sudo_lockdown_docker_reachable": sudo_lockdown and docker_reachable,
    "warnings": summary_warnings,
}
with open(os.path.join(os.environ["PW_REPORT_DIR"], "health.json"), "w") as fh:
    json.dump(health, fh, indent=2)

lines = ["", "### Intercept health", ""]
if summary_warnings:
    for w in summary_warnings:
        lines.append(f"> ⚠️ **{w}**")
        lines.append(">")
else:
    lines.append("✅ All intercept legs healthy.")
lines += [
    "",
    "| Check | Value |",
    "| --- | --- |",
    f"| Proxy process alive at teardown | {proxy_alive} |",
    f"| DNS server alive at teardown | {dns_alive} |",
    "| Boundary intact at teardown (rules + processes) | "
    + {True: "yes", False: "**no**", None: "not checked"}[boundary_intact] + " |",
    f"| Proxy-leg entries (HTTP/HTTPS/TCP) | {proxy_leg} |",
    f"| DNS entries | {dns} |",
    f"| iptables-only entries | {ipt} |",
    f"| IPv6 egress present (not TLS-inspected) | {'yes' if blindspot_ipv6 else 'no'} |",
    f"| Docker bridge present (container egress not inspected) | {'yes' if blindspot_docker else 'no'} |",
    f"| Sudo locked down for the job's steps (`disable-sudo`) | {'yes' if sudo_lockdown else 'no'} |",
    f"| Container egress interception | {container_egress} |",
    "",
]
summary_md = os.path.join(os.environ["PW_REPORT_DIR"], "summary.md")
try:
    with open(summary_md, "a") as fh:
        fh.write("\n".join(lines))
except OSError:
    pass

for w in warnings:
    print(f"::warning title=BuildFence health::{w}")
print(
    f"Health: proxy_leg={proxy_leg} dns={dns} iptables={ipt} "
    f"proxy_alive={proxy_alive} dns_alive={dns_alive}"
)
PYEOF
if [ "${TRANSPARENT}" = "true" ] && [ -f "${REPORT_DIR}/health.json" ] \
    && grep -q '"proxy_leg_entries": 0' "${REPORT_DIR}/health.json"; then
    echo "Proxy log tail (for diagnosing the zero-flow proxy leg):"
    tail -n 40 "${LOG_DIR}/proxy.log" 2>/dev/null || echo "(no proxy.log)"
fi
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 5. Write Job Summary
# ---------------------------------------------------------------------------
if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -f "${REPORT_DIR}/summary.md" ]; then
    if [ -d "$(dirname "${GITHUB_STEP_SUMMARY}")" ]; then
        cat "${REPORT_DIR}/summary.md" >> "${GITHUB_STEP_SUMMARY}"
    else
        echo "Warning: GITHUB_STEP_SUMMARY path not accessible"
    fi
fi

# ---------------------------------------------------------------------------
# 6. Set outputs and compute blocked count
# ---------------------------------------------------------------------------
BLOCKED_COUNT=0
MALFORMED_LINES=0
if [ -f "${REPORT_DIR}/report.json" ]; then
    BLOCKED_COUNT=$(python3 "${PROJECT_ROOT}/scripts/count_blocked.py" "${REPORT_DIR}/report.json")
    MALFORMED_LINES=$(python3 -I -c 'import json,sys; print(int(json.load(open(sys.argv[1])).get("malformed_log_lines", 0)))' "${REPORT_DIR}/report.json" 2>/dev/null || echo 0)
else
    REPORT_OK="false"
fi
# A baseline diff that did not run is "error", never "no new destinations".
NEW_DEST_COUNT=0
BASELINE_STATUS="off"
if [ "${BASELINE_ENABLED}" = "true" ]; then
    BASELINE_STATUS="error"
    if [ -f "${REPORT_DIR}/report.json" ]; then
        read -r BASELINE_STATUS NEW_DEST_COUNT < <(python3 -I -c '
import json, sys
b = json.load(open(sys.argv[1])).get("baseline") or {}
print(b.get("status", "error"), int(b.get("new_count", 0)))' "${REPORT_DIR}/report.json" 2>/dev/null || echo "error 0") || true
    fi
    [[ "${NEW_DEST_COUNT}" =~ ^[0-9]+$ ]] || { NEW_DEST_COUNT=0; BASELINE_STATUS="error"; }
fi

if [ -n "${GITHUB_OUTPUT:-}" ] && [ -d "$(dirname "${GITHUB_OUTPUT}")" ]; then
    echo "report-path=${REPORT_DIR}" >> "${GITHUB_OUTPUT}"
    echo "blocked-count=${BLOCKED_COUNT}" >> "${GITHUB_OUTPUT}"
    echo "new-destination-count=${NEW_DEST_COUNT}" >> "${GITHUB_OUTPUT}"
    if [ "${MODE}" = "enforce" ] && { [ "${BLOCKED_COUNT}" -gt 0 ] || [ "${BOUNDARY_INTACT}" = "false" ]; }; then
        echo "status=fail" >> "${GITHUB_OUTPUT}"
    else
        echo "status=pass" >> "${GITHUB_OUTPUT}"
    fi
    # Emit generated policy path when running in discovery mode (no policy file)
    GENERATED_POLICY="${REPORT_DIR}/network-policy.yml"
    if [ -f "${GENERATED_POLICY}" ]; then
        echo "generated-policy-path=${GENERATED_POLICY}" >> "${GITHUB_OUTPUT}"
        echo "BuildFence: Generated network-policy.yml written to ${GENERATED_POLICY}"
    else
        echo "generated-policy-path=" >> "${GITHUB_OUTPUT}"
    fi
    # Emit SARIF path for GitHub Security tab integration
    SARIF_FILE="${REPORT_DIR}/buildfence.sarif"
    if [ -f "${SARIF_FILE}" ]; then
        echo "sarif-path=${SARIF_FILE}" >> "${GITHUB_OUTPUT}"
    else
        echo "sarif-path=" >> "${GITHUB_OUTPUT}"
    fi
fi

# ---------------------------------------------------------------------------
# 7. Cleanup
# ---------------------------------------------------------------------------
echo "::group::BuildFence: Cleanup"

if [ "${SUDO_LOCKED}" = "true" ]; then
    # The proxy is still intercepting, and later steps (artifact upload, other
    # post-steps) find the CA through SSL_CERT_FILE / NODE_EXTRA_CA_CERTS.
    echo "Sudo lockdown: the CA bundle, root-owned state (/opt/buildfence, the trusted CA, watched secrets, the proxy user) and the proxy settings are left for the discarded VM"
else
    # Remove CA certificate and private key
    rm -rf "${CA_DIR}"
    sudo rm -rf /opt/buildfence
    pw_untrust_ca

    # Watched secret values handed to the proxy for payload scanning. Written 0600
    # and owned by buildfenceuser, but they must not outlive the job that needed
    # them — later steps run on the same runner.
    sudo rm -f "${NFW_WATCH_SECRETS_FILE:-/tmp/nfw-watch-secrets.json}" 2>/dev/null || true

    # Attribution helper artifacts. The events file can name processes and, when
    # attribution-cmdline was on, carry redacted command lines — job-scoped data
    # that later steps on the same runner have no business reading.
    sudo rm -f "${ATTRIBUTION_SOCKET}" "${ATTRIBUTION_EVENTS}" 2>/dev/null || true
    # Belt and braces: if the pid file was lost the helper would otherwise survive
    # teardown, still holding an audit rule.
    sudo pkill -f "attribution_helper.py" 2>/dev/null || true

    # disable-docker without disable-sudo: give the job's later steps Docker back.
    if [ -S "${NFW_DOCKER_SOCK:-}" ] && [[ "${NFW_DOCKER_SOCK_MODE:-}" =~ ^[0-7]{3,4}$ ]]; then
        sudo chmod "${NFW_DOCKER_SOCK_MODE}" "${NFW_DOCKER_SOCK}" 2>/dev/null || echo "Warning: could not restore ${NFW_DOCKER_SOCK} to mode ${NFW_DOCKER_SOCK_MODE}"
    fi

    # Explicit-proxy mode wrote the CA key into the runner user's own mitmproxy
    # confdir, which the next job on a persistent runner would find.
    if [ "${TRANSPARENT}" != "true" ] && [ "${TLS_INTERCEPT}" = "true" ]; then
        rm -f "${HOME}/.mitmproxy/mitmproxy-ca.pem" "${HOME}/.mitmproxy/mitmproxy-ca.p12" \
            "${HOME}/.mitmproxy/mitmproxy-ca-cert.pem" "${HOME}/.mitmproxy/mitmproxy-ca-cert.p12" \
            "${HOME}/.mitmproxy/mitmproxy-ca-cert.cer" 2>/dev/null || true
    fi
fi

# Unset proxy env vars for subsequent steps
if [ -n "${GITHUB_ENV:-}" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    echo "HTTP_PROXY=" >> "${GITHUB_ENV}"
    echo "HTTPS_PROXY=" >> "${GITHUB_ENV}"
    echo "http_proxy=" >> "${GITHUB_ENV}"
    echo "https_proxy=" >> "${GITHUB_ENV}"
    # The CA file the trust variables name is gone, and GITHUB_ENV cannot unset
    # them: hand back what the job had, else the system bundle.
    if [ "${TLS_INTERCEPT}" = "true" ]; then
        SYSTEM_CA_BUNDLE=""
        for _bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
            if [ -f "${_bundle}" ]; then
                SYSTEM_CA_BUNDLE="${_bundle}"
                break
            fi
        done
        for _var in SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE GIT_SSL_CAINFO NODE_EXTRA_CA_CERTS NPM_CONFIG_CAFILE PIP_CERT CARGO_HTTP_CAINFO; do
            _orig_var="NFW_ORIG_${_var}"
            _value="${!_orig_var:-}"
            [ -n "${_value}" ] && [ -e "${_value}" ] || _value="${SYSTEM_CA_BUNDLE}"
            echo "${_var}=${_value}" >> "${GITHUB_ENV}"
        done
    fi
fi

echo "Cleanup complete"
echo "::endgroup::"

# ---------------------------------------------------------------------------
# 7.5. Remove proxy user (transparent mode only)
# ---------------------------------------------------------------------------
if [ "${TRANSPARENT}" = "true" ] && [ "${SUDO_LOCKED}" != "true" ]; then
    echo "::group::BuildFence: Remove proxy user"
    sudo userdel buildfenceuser 2>/dev/null || true
    sudo userdel mitmproxyuser 2>/dev/null || true
    sudo rm -rf /home/mitmproxyuser /home/buildfenceuser 2>/dev/null || true
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 7.6. Restore the host to its pre-job baseline
# ---------------------------------------------------------------------------
# Catches what the targeted removals above cannot: rules a crashed earlier
# setup duplicated, sysctls, a resolver that was never systemd-resolved.
if [ "${SUDO_LOCKED}" != "true" ]; then
    echo "::group::BuildFence: Restore host state"
    pw_restore_host
    PW_RESTORED="true"
    echo "::endgroup::"
fi

# ---------------------------------------------------------------------------
# 8. Exit code
# ---------------------------------------------------------------------------
if [ "${BOUNDARY_INTACT}" = "false" ]; then
    BOUNDARY_SUMMARY="$(printf '%s' "${BOUNDARY_MISSING}" | paste -sd ';' - | sed 's/;/; /g')"
    if [ "${MODE}" != "enforce" ]; then
        echo "::warning title=BuildFence boundary::firewall boundary was not intact at teardown, so part of the job ran unmonitored. Missing: ${BOUNDARY_SUMMARY}"
    elif [ "${FAIL_ON_BLOCK}" = "false" ]; then
        echo "::warning title=BuildFence boundary::enforce boundary was not intact at teardown (missing: ${BOUNDARY_SUMMARY}); fail-on-block is false, so the job continues."
    else
        echo "::error title=BuildFence boundary::enforce boundary was not intact at teardown, so part of the job ran unenforced — failing closed. Missing: ${BOUNDARY_SUMMARY}"
        exit 1
    fi
fi
# A verdict computed from a missing or partly unreadable log is not a pass.
if [ "${MODE}" = "enforce" ] && { [ "${REPORT_OK}" != "true" ] || [ "${MALFORMED_LINES}" -gt 0 ]; }; then
    if [ "${FAIL_ON_BLOCK}" = "false" ]; then
        echo "::warning::BuildFence: enforce mode could not verify this run (report generated: ${REPORT_OK}, unparsable log lines: ${MALFORMED_LINES}); fail-on-block is false, so the job continues."
    else
        echo "::error::BuildFence: enforce mode could not verify this run (report generated: ${REPORT_OK}, unparsable log lines: ${MALFORMED_LINES}) — failing closed."
        exit 1
    fi
fi
if [ "${BASELINE_STATUS:-off}" = "error" ] || [ "${NEW_DEST_COUNT:-0}" -gt 0 ]; then
    if [ "${BASELINE_STATUS:-off}" = "error" ]; then
        BASELINE_MSG="the baseline diff could not be computed"
    else
        BASELINE_MSG="${NEW_DEST_COUNT} destination(s) not in the baseline (${BASELINE_LABEL})"
    fi
    if [ "${FAIL_ON_NEW_DESTINATION:-false}" = "true" ]; then
        echo "::error title=BuildFence baseline::${BASELINE_MSG} — failing (fail-on-new-destination). Commit baseline.network-policy.yml from the report artifact to accept them."
        exit 1
    fi
    echo "::warning title=BuildFence baseline::${BASELINE_MSG}. Commit baseline.network-policy.yml from the report artifact to accept them."
fi
if [ "${MODE}" = "enforce" ] && [ "${BLOCKED_COUNT}" -gt 0 ]; then
    if [ "${FAIL_ON_BLOCK}" = "false" ]; then
        echo "::warning::BuildFence: blocked ${BLOCKED_COUNT} connection(s) in enforce mode; fail-on-block is false, so the job continues. The traffic was still blocked."
    else
        echo "::error::BuildFence: blocked ${BLOCKED_COUNT} connection(s) in enforce mode — stopping the pipeline. Set fail-on-block: false to block the traffic but let the job continue, or use monitor mode to only observe."
        exit 1
    fi
fi
