#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = [
#     "pyyaml>=6.0.4",
# ]
# ///
"""Offline checks of charts/deckhand and its add-ons, deckhand-bedrock and deckhand-aws: they lint, render valid manifests for each way to install
them, refuse values that would break or open up an install, and keep to the rules below. Needs helm; with kubeconform
(KUBECONFORM, or on PATH) the manifests are checked against the Kubernetes schemas too."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DECKHAND, BEDROCK, BROKER = (ROOT / "charts" / c for c in ("deckhand", "deckhand-bedrock", "deckhand-aws"))
KUBE = "1.37.0"
PROFILE = "arn:aws:bedrock:us-east-1:111122223333:application-inference-profile/abc"

TEAM = {
    "team": "acme",
    "hostname": "acme.example.com",
    "oidc": {"issuerUrl": "https://sso.example.com", "allowedGroups": ["acme_users"]},
    "adminGroups": ["acme_admins"],
}
PROXY = {
    "invokerRoleArn": "arn:aws:iam::111122223333:role/x",
    "modelProfiles": {"claude-sonnet-5-5": PROFILE},
}
BASE = {DECKHAND: TEAM, BEDROCK: PROXY, BROKER: {"groups": ["acme_aws"], "allowedAccounts": ["111122223333"]}}
EXTERNAL_DB = {"bundled": False, "external": {"host": "db.example.com", "cidrs": ["10.0.0.5/32"]}}
CIDR = [{"ipBlock": {"cidr": "10.8.0.0/16"}}]

# (chart, what it shows, values)
GOOD = [
    (DECKHAND, "defaults", {}),
    (DECKHAND, "ingress", {"route": {"type": "ingress", "ingress": {"className": "nginx", "tlsSecret": "tls"}}}),
    (DECKHAND, "external database", {"postgres": {**EXTERNAL_DB}}),
    (DECKHAND, "external database, private CA", {"postgres": {"bundled": False, "external": {**EXTERNAL_DB["external"], "caConfigMap": "db-ca"}}}),
    (DECKHAND, "SSH, Bedrock and Prometheus", {
        "ssh": {"enabled": True, "host": "ssh.example.com", "from": CIDR, "service": {"type": "LoadBalancer"}},
        "bedrock": {"enabled": True, "groups": ["acme_bedrock"]},
        "gateway": {"prometheusUrl": "http://prometheus.monitoring.svc:9090"},
    }),
    (DECKHAND, "another registry", {"image": {"registry": "registry.example.com/deckhand", "pullSecrets": ["pull"]}}),
    (DECKHAND, "AWS in workspaces", {"aws": {"enabled": True, "groups": ["acme_aws"]}}),
    (BROKER, "defaults", {}),
    (BROKER, "any account, external database", {"allowedAccounts": ["*"], "postgres": EXTERNAL_DB}),
    (BEDROCK, "access key", {}),
    (BEDROCK, "web identity", {"credentials": {"type": "webIdentity"}, "serviceAccount": {"annotations": {"eks.amazonaws.com/role-arn": "x"}}}),
    (BEDROCK, "pod identity, external database", {"credentials": {"type": "podIdentity"}, "postgres": EXTERNAL_DB}),
]  # fmt: skip

# (chart, values, part of the message)
BAD = [
    (DECKHAND, {"team": "Acme"}, "team"),
    (DECKHAND, {"team": "globex"}, "install team globex in namespace deckhand-globex"),
    (DECKHAND, {"oidc": {"allowedGroups": []}}, "everyone the issuer knows"),
    (DECKHAND, {"oidc": {"issuerUrl": "http://sso.example.com"}}, "issuerUrl"),
    (DECKHAND, {"adminGroups": []}, "adminGroups"),
    (DECKHAND, {"network": {"routeFrom": []}}, "network.routeFrom"),
    (DECKHAND, {"postgres": {"bundled": False}}, "postgres.external.host"),
    (DECKHAND, {"ssh": {"enabled": True}}, "ssh.host"),
    (DECKHAND, {"ssh": {"mode": "open"}}, "mode"),
    (DECKHAND, {"workspaces": {"defaultPersona": "nobody"}}, "defaultPersona"),
    (DECKHAND, {"personaGroups": [{"group": "g", "persona": "nobody"}]}, "no persona nobody"),
    (DECKHAND, {"gateway": {"replica": 3}}, "replica"),  # a typo, not silence
    (DECKHAND, {"network": {"prometheus": [{}]}}, "prometheus"),  # an empty peer admits everyone
    (DECKHAND, {"aws": {"enabled": True}}, "aws.groups"),
    (BROKER, {"groups": []}, "SSO groups"),
    (BROKER, {"allowedAccounts": []}, "allowedAccounts"),  # nobody opens it to every account by forgetting this
    (BROKER, {"allowedAccounts": ["1234"]}, "allowedAccounts"),
    (BEDROCK, {"modelProfiles": None}, "modelProfiles"),
    (BEDROCK, {"modelProfiles": {"claude-sonnet-5-5": "us.anthropic.claude-sonnet-5-5"}}, "not an application inference profile"),
    (BEDROCK, {"invokerRoleArn": ""}, "invokerRoleArn"),
    (BEDROCK, {"credentials": {"type": "webIdentity"}}, "serviceAccount.annotations"),
]  # fmt: skip

# Teams get no say over the cluster: what is cluster-wide is the platform's (scripts/deckhand_platform.py).
NAMESPACED = {
    "ConfigMap", "CronJob", "Deployment", "HTTPRoute", "Ingress", "NetworkPolicy", "PersistentVolumeClaim",
    "PodDisruptionBudget", "Service", "ServiceAccount", "StatefulSet",
}  # fmt: skip
AWS = re.compile(
    r"amazonaws|\barn:|\bAWS_(?!BEARER|REGION|CA_BUNDLE)|dynamodb|secretsmanager|eks\.amazonaws",
    re.IGNORECASE,
)

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if not ok:
        failures.append(name)
        print(f"FAIL {name}: {detail[:1500]}", file=sys.stderr)


def merge(a: dict, b: dict) -> dict:
    return a | {
        k: merge(a[k], v) if isinstance(v, dict) and isinstance(a.get(k), dict) else v for k, v in b.items()
    }


def helm(command: str, chart: Path, values: dict, namespace: str = "deckhand-acme") -> tuple[int, str]:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
        yaml.safe_dump(merge(BASE[chart], values), f)
        f.flush()
        name = [] if command == "lint" else ["test"]
        args = ["helm", command, *name, str(chart), "-n", namespace, "--kube-version", KUBE, "-f", f.name]
        r = subprocess.run(args, capture_output=True, text=True, check=False)
    return r.returncode, r.stdout if r.returncode == 0 else r.stderr + r.stdout


def pod_specs(doc: dict) -> list[dict]:
    spec = doc.get("spec", {})
    if doc["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return [spec["template"]["spec"]] if "template" in spec else []


def rules(name: str, chart: Path, docs: list[dict]) -> None:
    for d in docs:
        what = f"{name}: {d['kind']} {d['metadata']['name']}"
        check(f"{what} is namespaced", d["kind"] in NAMESPACED, "not a kind a team's release may have")
        check(f"{what} sets no namespace", "namespace" not in d["metadata"])
        check(f"{what} holds no Secret data", d["kind"] != "Secret")
        if chart == DECKHAND:
            found = AWS.search(yaml.safe_dump(d))
            check(f"{what} knows no AWS", found is None, str(found))
        for spec in pod_specs(d):
            check(f"{what} mounts no API token", spec.get("automountServiceAccountToken") is False)
            check(f"{what} runs as non-root", spec["securityContext"].get("runAsNonRoot") is True)
            for c in spec["containers"] + spec.get("initContainers", []):
                sc = c["securityContext"]
                check(f"{what} drops capabilities", sc["capabilities"]["drop"] == ["ALL"])
                check(f"{what} can't escalate", sc["allowPrivilegeEscalation"] is False)
    covered = {
        d["spec"]["podSelector"].get("matchLabels", {}).get("app")
        for d in docs
        if d["kind"] == "NetworkPolicy"
    }
    apps = {d["metadata"]["labels"]["app"] for d in docs if pod_specs(d)}
    check(f"{name}: every workload has its NetworkPolicy", apps <= covered, str(apps - covered))


def shared_helpers() -> None:
    """The add-ons' copies of the main chart's helpers."""

    def blocks(*files: Path) -> dict[str, str]:
        text = "\n".join(f.read_text() for f in files)
        parts = re.split(r'(?=\{\{- define ")', text)
        return {
            m[1]: p.split("{{/*")[0].strip() for p in parts if (m := re.match(r'\{\{- define "([^"]+)"', p))
        }

    theirs = blocks(*(DECKHAND / "templates").glob("_*.tpl"))
    for chart in (BEDROCK, BROKER):
        for name, text in blocks(chart / "templates/_shared.tpl").items():
            check(f"{chart.name}/_shared.tpl: {name} agrees with charts/deckhand", text == theirs.get(name))


def main() -> None:
    kubeconform = os.environ.get("KUBECONFORM") or shutil.which("kubeconform")
    for chart, what, values in GOOD:
        name = f"{chart.name} ({what})"
        code, text = helm("lint", chart, values)
        check(f"{name} lints", code == 0 and "[WARNING]" not in text, text)
        code, text = helm("template", chart, values)
        check(f"{name} renders", code == 0, text)
        if code:
            continue
        rules(name, chart, [d for d in yaml.safe_load_all(text) if d])
        if kubeconform:
            r = subprocess.run(
                [kubeconform, "-strict", "-ignore-missing-schemas"],
                input=text,
                capture_output=True,
                text=True,
                check=False,
            )
            check(f"{name} is valid", r.returncode == 0, r.stdout + r.stderr)
    for chart, values, message in BAD:
        code, text = helm("template", chart, values)
        check(f"{chart.name} refuses {values}", code != 0 and message in text, text)
    for chart in BASE:
        code, text = helm("template", chart, {}, namespace="default")
        check(f"{chart.name} refuses namespace default", code != 0 and "deckhand-" in text, text)
    shared_helpers()
    if failures:
        sys.exit(f"{len(failures)} failed")
    print(
        f"charts ok: {len(GOOD)} installs, {len(BAD) + len(BASE)} refusals{'' if kubeconform else ' (no kubeconform)'}"
    )


if __name__ == "__main__":
    main()
