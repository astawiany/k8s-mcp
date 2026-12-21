#!/usr/bin/env bash
# kind integration tests (make integration). Docker, kind, kubectl, curl and
# Go are required; versions come from versions.env.
#
# Creates ONE throwaway single-node kind cluster named k8s-mcp-it, with its
# kubeconfig in a private temp file (the user's kubeconfig is never read or
# written), installs Flux (source, kustomize and helm controllers only) from
# the sha256-verified release manifests, applies test/integration/fixtures,
# waits for each fixture to reach its broken state (bounded polls), builds
# two read-only identities, runs `go test -tags integration` and ALWAYS
# deletes the cluster (trap EXIT). metrics-server is not installed: the top
# test asserts available=false.
#
# Environment: IT_GO_TEST_ARGS  extra `go test` arguments (e.g. -run TestX).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
HERE="$ROOT/test/integration"
# shellcheck disable=SC1091
source "$ROOT/versions.env"

CLUSTER=k8s-mcp-it
CTX="kind-$CLUSTER"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/k8s-mcp-it.XXXXXX")
KC="$WORK/kubeconfig"
# Every kubectl and kind call below uses this file; nothing else is touched.
export KUBECONFIG="$KC"

created=0
start=$SECONDS
phase_start=$SECONDS
timings=()

die() {
	echo "run.sh: $*" >&2
	exit 1
}

phase() {
	local now=$SECONDS
	if [[ -n ${current_phase:-} ]]; then
		timings+=("$(printf '%-34s %4ds' "$current_phase" $((now - phase_start)))")
	fi
	current_phase=$1
	phase_start=$now
	echo "== [$((now - start))s] $1"
}

# Diagnostics of a failed run (written before the cluster is deleted; CI uploads the directory).
# Never dumped: Secrets (no `get secret`), kubeconfigs. Every dumped file is then scanned for the
# known canary, its base64 form, the ServiceAccount tokens minted by sa_kubeconfig and any JWT
# (eyJ...); a file with a hit is deleted and an error is printed. The intentional fake canaries of the
# log-injection fixture are not scrub patterns (they would flag every failed run); its pod logs are
# removed from the export instead.
DIAG_DIR=${IT_DIAG_DIR:-$ROOT/.integration-diagnostics}
SCRUB_VALUES=(k8smcp-canary-secret-value-7f3a9c2e51d4 azhzbWNwLWNhbmFyeS1zZWNyZXQtdmFsdWUtN2YzYTljMmU1MWQ0)
# prune_export <dir>: reduce the output of `kind export logs` to an allow-list before it leaves the
# runner (the artifact of a public repository is downloadable by anyone signed in to GitHub). kind
# copies each node's whole /var/log (pods/, containers/, apt, alternatives.log, ...) next to
# kubelet.log, containerd.log, journal.log and inspect.json. Symlinks inside kept pod dirs are deleted too. Kept: the top-level kind-version.txt and
# docker-info.txt; per node kubelet.log, containerd.log, journal.log, inspect.json,
# kubernetes-version.txt and pods/{kube-system,flux-system,local-path-storage}_* (contents intact).
# Everything else is removed. rm -rf and find never follow symlinks, so a link is removed, not its target.
prune_export() {
	local root=$1 top node ent pd
	[[ -d $root ]] || return 0
	while IFS= read -r -d '' top; do
		if [[ -d $top && ! -L $top ]]; then
			node=$top
			while IFS= read -r -d '' ent; do
				case ${ent##*/} in
				kubelet.log | containerd.log | journal.log | inspect.json | kubernetes-version.txt)
					[[ -f $ent && ! -L $ent ]] || rm -rf "$ent" ;;
				pods)
					if [[ -d $ent && ! -L $ent ]]; then
						while IFS= read -r -d '' pd; do
							case ${pd##*/} in
							kube-system_* | flux-system_* | local-path-storage_*)
								if [[ -d $pd && ! -L $pd ]]; then
									# no symlinks in what is uploaded (upload tools may follow them)
									find "$pd" -type l -delete
								else
									rm -rf "$pd"
								fi ;;
							*) rm -rf "$pd" ;;
							esac
						done < <(find "$ent" -mindepth 1 -maxdepth 1 -print0)
					else
						rm -rf "$ent"
					fi ;;
				*) rm -rf "$ent" ;;
				esac
			done < <(find "$node" -mindepth 1 -maxdepth 1 -print0)
		else
			case ${top##*/} in
			kind-version.txt | docker-info.txt) [[ -f $top && ! -L $top ]] || rm -rf "$top" ;;
			*) rm -rf "$top" ;;
			esac
		fi
	done < <(find "$root" -mindepth 1 -maxdepth 1 -print0)
}

# sweep_fixture_markers <dir>: belt and braces. Delete any remaining regular file that holds the
# intentional fake credentials of the log-injection fixture or the Secret canary. Silent: the exit
# code of the run is not touched, and the markers are not scrub errors (they are planted on purpose).
sweep_fixture_markers() {
	local f m
	while IFS= read -r -d '' f; do
		for m in ghp_K8sMcpCanary 'BEGIN RSA PRIVATE KEY' k8smcp-canary-secret-value; do
			if grep -qF -- "$m" "$f" 2>/dev/null; then
				rm -f "$f"
				break
			fi
		done
	done < <(find "$1" -type f -print0)
}

dump_diagnostics() {
	local d=$DIAG_DIR name f v leaked=0 pd
	rm -rf "$d"
	mkdir -p "$d/flux-logs"
	# A dead API server must not hang the dump (the main run keeps the plain k).
	kd() { k --request-timeout=20s "$@"; }
	echo "== diagnostics -> $d"
	{
		kd get pods,events -A -o wide
	} >"$d/pods-events.txt" 2>&1 || true
	kd get pods -A --no-headers 2>/dev/null | while read -r ns name ready status _; do
		# describe pods that are not fully ready or not Running/Completed
		[[ $status == Completed || ($status == Running && ${ready%%/*} == "${ready##*/}") ]] && continue
		kd -n "$ns" describe pod "$name" >"$d/describe-$ns-$name.txt" 2>&1 || true
	done
	for name in $(kd -n flux-system get pods -o name 2>/dev/null); do
		kd -n flux-system logs "$name" --all-containers --tail=200 >"$d/flux-logs/${name#pod/}.log" 2>&1 || true
	done
	if command -v timeout >/dev/null 2>&1; then
		timeout 120 kind export logs "$d/kind" --name "$CLUSTER" >/dev/null 2>&1 || true
	else
		kind export logs "$d/kind" --name "$CLUSTER" >/dev/null 2>&1 || true
	fi
	prune_export "$d/kind"
	while IFS= read -r -d '' f; do
		for v in "${SCRUB_VALUES[@]}"; do
			if grep -qF -- "$v" "$f"; then
				echo "run.sh: ERROR: diagnostics file ${f#"$d"/} contains a secret value; deleted" >&2
				rm -f "$f"
				leaked=1
				break
			fi
		done
		[[ -e $f ]] && grep -qE 'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.' "$f" && {
			echo "run.sh: ERROR: diagnostics file ${f#"$d"/} contains a JWT; deleted" >&2
			rm -f "$f"
			leaked=1
		}
	done < <(find "$d" -type f -print0)
	sweep_fixture_markers "$d"
	echo "== diagnostics summary (bounded)"
	head -c 6000 "$d/pods-events.txt" 2>/dev/null | head -n 60 || true
	return "$leaked"
}

cleanup() {
	local rc=$?
	trap - EXIT INT TERM
	if [[ $rc -ne 0 && $created -eq 1 ]]; then
		# The original exit code (e.g. 130 after INT, or the failing test's) is kept; a leak is
		# reported by dump_diagnostics itself (error on stderr, file deleted).
		dump_diagnostics || true
	fi
	phase "delete cluster"
	if [[ $created -eq 1 ]]; then
		kind delete cluster --name "$CLUSTER" --kubeconfig "$KC" || { [[ $rc -ne 0 ]] || rc=1; }
	fi
	rm -rf "$WORK"
	phase "done"
	echo "== timings"
	printf '  %s\n' "${timings[@]}"
	printf '  %-34s %4ds\n' "total" $((SECONDS - start))
	if [[ $rc -eq 0 ]]; then echo "== integration: PASS"; else echo "== integration: FAIL (exit $rc)"; fi
	exit "$rc"
}

# k runs kubectl against the test cluster only.
k() {
	kubectl --kubeconfig "$KC" --context "$CTX" "$@"
}

# poll <timeout-s> <description> <regex> <kubectl get args...>: re-reads the
# object every 2s until the output matches regex, or fails at the timeout.
poll() {
	local timeout=$1 desc=$2 re=$3
	shift 3
	local deadline=$((SECONDS + timeout)) got
	while :; do
		got=$(k get "$@" 2>/dev/null || true)
		if [[ $got =~ $re ]]; then
			echo "  ok ($((timeout - deadline + SECONDS))s): $desc = $got"
			return 0
		fi
		((SECONDS < deadline)) || die "timed out after ${timeout}s waiting for $desc (last: '${got}')"
		sleep 2
	done
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# sa_kubeconfig <namespace> <serviceaccount> <context> <file>: a kubeconfig
# that authenticates as the ServiceAccount with a short-lived token.
sa_kubeconfig() {
	local ns=$1 sa=$2 ctx=$3 out=$4 server ca token
	server=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')
	ca=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
	token=$(k -n "$ns" create token "$sa" --duration=1h)
	SCRUB_VALUES+=("$token")
	(
		umask 077
		cat >"$out" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: $CLUSTER
  cluster:
    server: $server
    certificate-authority-data: $ca
users:
- name: $sa
  user:
    token: $token
contexts:
- name: $ctx
  context: {cluster: $CLUSTER, user: $sa}
current-context: $ctx
EOF
	)
}

# can_i_no <identity> <verb> <resource> <namespace>: RBAC must deny.
can_i_no() {
	local got
	got=$(k auth can-i "$2" "$3" -n "$4" --as="$1" 2>/dev/null || true)
	[[ $got == no ]] || die "RBAC: $1 can $2 $3 in $4 (got '$got', want 'no')"
	echo "  ok: kubectl auth can-i $2 $3 -n $4 --as=$1 -> $got"
}

phase "preflight"
for c in docker kind kubectl go curl tar; do
	command -v "$c" >/dev/null 2>&1 || die "$c is not installed"
done
kv=$(kind version | awk '{print $2}')
[[ $kv == "v$KIND_VERSION" ]] || die "kind $kv found, versions.env pins v$KIND_VERSION"
docker info >/dev/null 2>&1 || die "docker is not running"
kubectl_v=$(kubectl version --client 2>/dev/null | awk '/^Client Version:/ {print $3}')
[[ $kubectl_v == "v$KUBECTL_VERSION" ]] ||
	echo "run.sh: WARNING: kubectl $kubectl_v differs from KUBECTL_VERSION v$KUBECTL_VERSION (scripts/ci-install-tools.sh kubectl)" >&2
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
	die "a kind cluster named $CLUSTER already exists; it is not ours to delete (kind delete cluster --name $CLUSTER)"
fi
trap cleanup EXIT
trap 'exit 130' INT TERM

phase "create kind cluster"
created=1
kind create cluster --name "$CLUSTER" --image "$KIND_NODE_IMAGE" --kubeconfig "$KC" --wait 180s
# Refuse to touch anything but the cluster just created.
[[ $(kubectl --kubeconfig "$KC" config current-context) == "$CTX" ]] || die "kube context is not $CTX"
[[ $(k config view --minify -o jsonpath='{.clusters[0].cluster.server}') =~ ^https://127\.0\.0\.1:[0-9]+$ ]] ||
	die "context $CTX does not point at a local kind API server"

phase "install flux (verified manifests)"
flux_images=("$FLUX_SOURCE_CONTROLLER_IMAGE" "$FLUX_KUSTOMIZE_CONTROLLER_IMAGE" "$FLUX_HELM_CONTROLLER_IMAGE")
mkdir -p "$WORK/flux/manifests"
curl -fsSL --retry 3 -o "$WORK/flux/manifests.tar.gz" \
	"https://github.com/fluxcd/flux2/releases/download/v${FLUX_VERSION}/manifests.tar.gz"
got=$(sha256 "$WORK/flux/manifests.tar.gz")
[[ $got == "$FLUX_MANIFESTS_SHA256" ]] || die "flux manifests sha256 $got, want $FLUX_MANIFESTS_SHA256"
echo "  ok: manifests.tar.gz sha256 $got"
tar -xzf "$WORK/flux/manifests.tar.gz" -C "$WORK/flux/manifests"
{
	echo "apiVersion: kustomize.config.k8s.io/v1beta1"
	echo "kind: Kustomization"
	echo "namespace: flux-system"
	echo "resources: [namespace.yaml, manifests/rbac.yaml, manifests/source-controller.yaml,"
	echo "  manifests/kustomize-controller.yaml, manifests/helm-controller.yaml]"
	echo "images:"
	# manifests.tar.gz names the images fluxcd/<name>:<tag>, install.yaml
	# ghcr.io/fluxcd/<name>:<tag>; kustomize matches names exactly, so both
	# spellings are rewritten to the pinned ghcr.io digest.
	for img in "${flux_images[@]}"; do
		repo=${img%@*}
		for name in "$repo" "${repo#ghcr.io/}"; do
			echo "- name: $name"
			echo "  newName: $repo"
			echo "  digest: ${img#*@}"
		done
	done
} >"$WORK/flux/kustomization.yaml"
printf 'apiVersion: v1\nkind: Namespace\nmetadata:\n  name: flux-system\n' >"$WORK/flux/namespace.yaml"
k apply --server-side -k "$WORK/flux"
# Every flux-system container must run a pinned digest from versions.env.
deployed=$(k -n flux-system get deploy -o jsonpath='{range .items[*]}{range .spec.template.spec.containers[*]}{.image}{"\n"}{end}{end}')
[[ $(wc -l <<<"$deployed") -eq ${#flux_images[@]} ]] || die "flux-system runs $(wc -l <<<"$deployed") containers, want ${#flux_images[@]}"
while read -r img; do
	[[ $img == *@sha256:* && " ${flux_images[*]} " == *" $img "* ]] || die "flux-system image $img is not a pinned digest from versions.env"
	echo "  ok: $img"
done <<<"$deployed"

phase "apply fixtures"
k apply -f "$ROOT/deploy/rbac/readonly-clusterrole.yaml"
for f in 10-workloads 20-secret 30-log-injection 50-ns-reader; do
	sed "s|@BUSYBOX_IMAGE@|$BUSYBOX_IMAGE|g" "$HERE/fixtures/$f.yaml" | k apply --server-side -f -
done
k wait --for=condition=Established --timeout=60s \
	crd/gitrepositories.source.toolkit.fluxcd.io crd/helmrepositories.source.toolkit.fluxcd.io \
	crd/kustomizations.kustomize.toolkit.fluxcd.io crd/helmreleases.helm.toolkit.fluxcd.io
k apply --server-side -f "$HERE/fixtures/40-flux.yaml"

phase "wait for fixture states"
for d in source-controller kustomize-controller helm-controller; do
	k -n flux-system rollout status "deploy/$d" --timeout=240s
done
k -n broken rollout status deploy/healthy --timeout=180s
# Kubernetes 1.37 can leave the container in state terminated (STATUS "Error") between restarts, so
# the CrashLoopBackOff waiting reason is not always visible; repeated restarts are what matters.
poll 180 "crashloop restarts" '^([3-9]|[1-9][0-9]+)$' -n broken pod -l app=crashloop \
	-o jsonpath='{.items[0].status.containerStatuses[0].restartCount}'
poll 180 "oomkilled last termination" '^OOMKilled$' -n broken pod -l app=oomkilled \
	-o jsonpath='{.items[0].status.containerStatuses[0].lastState.terminated.reason}'
poll 180 "imagepull waiting reason" '^(ErrImagePull|ImagePullBackOff)$' -n broken pod -l app=imagepull \
	-o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}'
poll 120 "unschedulable PodScheduled reason" '^Unschedulable$' -n broken pod -l app=unschedulable \
	-o jsonpath='{.items[0].status.conditions[?(@.type=="PodScheduled")].reason}'
poll 180 "failing-readiness phase/started/ready" '^Running/true/false$' -n broken pod -l app=failing-readiness \
	-o jsonpath='{.items[0].status.phase}/{.items[0].status.containerStatuses[0].started}/{.items[0].status.containerStatuses[0].ready}'
k -n broken wait pod/log-injection pod/secret-user --for=condition=Ready --timeout=180s
poll 180 "GitRepository unreachable Ready status/reason" '^False/GitOperationFailed$' -n broken gitrepository/unreachable \
	-o jsonpath='{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}'
# Whether Flux itself already hides the URL password (the tool scrubs it
# either way; the tests check that no output contains it).
raw=$(k -n broken get gitrepository/unreachable -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')
if [[ $raw == *s3cr3tpass-k8smcp* ]]; then
	echo "  note: the raw GitRepository Ready message contains the URL password (Flux does not mask it)"
else
	echo "  note: the raw GitRepository Ready message does not contain the URL password (Flux masks it): ${raw:0:120}"
fi
poll 180 "HelmRelease failing Ready" '^False$' -n broken helmrelease/failing \
	-o jsonpath='{.status.conditions[?(@.type=="Ready")].status}'

phase "read-only identities"
sa_kubeconfig k8s-mcp k8s-mcp k8s-mcp-readonly "$WORK/readonly.kubeconfig"
sa_kubeconfig broken ns-reader k8s-mcp-ns-reader "$WORK/ns-reader.kubeconfig"
for id in system:serviceaccount:k8s-mcp:k8s-mcp system:serviceaccount:broken:ns-reader; do
	can_i_no "$id" get secrets broken
	can_i_no "$id" list secrets broken
	can_i_no "$id" create pods broken
done
can_i_no system:serviceaccount:broken:ns-reader list nodes default

phase "go test -tags integration"
# shellcheck disable=SC2086
K8S_MCP_IT_KUBECONFIG="$KC" \
	K8S_MCP_IT_NODE_IMAGE="$KIND_NODE_IMAGE" \
	K8S_MCP_IT_READONLY_KUBECONFIG="$WORK/readonly.kubeconfig" \
	K8S_MCP_IT_NSREADER_KUBECONFIG="$WORK/ns-reader.kubeconfig" \
	go -C "$ROOT" test -tags integration -count=1 -timeout 10m -v ${IT_GO_TEST_ARGS:-} ./test/integration/...
