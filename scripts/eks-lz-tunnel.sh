#!/usr/bin/env bash
# eks-lz-tunnel.sh: reach the private API endpoint in LZ mode (ADR-0007).
#
#   1. points the netseg-eks context at https://127.0.0.1:$LZ_TUNNEL_PORT with
#      tls-server-name set to the real endpoint host, so the API server
#      certificate still verifies against the name it was issued for
#   2. unless --kubeconfig-only, starts a Session Manager port forward from that
#      local port, through the tunnel instance, to the endpoint on 443. It runs
#      in the foreground until Ctrl-C: keep it open in its own terminal for the
#      whole session (kubectl, the Hubble relay port-forward and the runner all
#      go through it).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
: "${AWS_PROFILE:?set AWS_PROFILE to the lab (prod) account}"
port="${LZ_TUNNEL_PORT:-8443}"

out() { terraform -chdir="$root/infra" output -raw "$1"; }
[[ "$(out network_mode)" == "lz" ]] || { echo "eks-lz-tunnel: the stack is not in LZ mode" >&2; exit 1; }
region="$(out region)"
endpoint="$(out cluster_endpoint)"
host="${endpoint#https://}"
instance="$(out tunnel_instance_id)"
export AWS_REGION="$region"

eval "$(out configure_kubectl)" >/dev/null
arn="$(kubectl config view -o jsonpath='{.contexts[?(@.name=="netseg-eks")].context.cluster}')"
kubectl config set-cluster "$arn" --server="https://127.0.0.1:$port" --tls-server-name="$host" >/dev/null
echo "eks-lz-tunnel: netseg-eks -> https://127.0.0.1:$port (tls-server-name $host)"
[[ "${1:-}" == "--kubeconfig-only" ]] && exit 0

command -v session-manager-plugin >/dev/null || {
	echo "eks-lz-tunnel: install the Session Manager plugin first" >&2
	exit 1
}
echo "eks-lz-tunnel: forwarding 127.0.0.1:$port to $host:443 through $instance (Ctrl-C ends it)"
# Session Manager ends a session after 20 idle minutes (the account's
# idleSessionTimeout), which drops the port mid-run. Reconnect until Ctrl-C.
trap 'exit 0' INT TERM
while true; do
	aws ssm start-session --target "$instance" \
		--document-name AWS-StartPortForwardingSessionToRemoteHost \
		--parameters "{\"host\":[\"$host\"],\"portNumber\":[\"443\"],\"localPortNumber\":[\"$port\"]}" || true
	echo "eks-lz-tunnel: session ended, reconnecting" >&2
	sleep 2
done
