"""Validate the digest-bound Security Portfolio module contract."""

import hashlib
import json
from pathlib import Path


# Keep the reviewed description separate from the machine-readable fields.
INTRO_SHA256 = "c904ce8b6787d30b07d958240588d5f52fab6fd2194749aab0b58a56d662ac7b"


def validate_map(text: str) -> None:
    prefix, marker, payload = text.partition("```json\n")
    raw, end, tail = payload.partition("\n```")
    if not marker or not end or tail.strip():
        raise SystemExit("ambiguous repository map")
    if hashlib.sha256(prefix.encode("utf-8")).hexdigest() != INTRO_SHA256:
        raise SystemExit("ambiguous repository map")
    expected = {
        "kind": "repository-map/v1",
        "repository": "llm-safety-playbooks",
        "stable_ref": "main",
        "task_ref": "codex/*",
        "grants": [],
    }

    def unique(items):
        data = dict(items)
        if len(data) != len(items):
            raise SystemExit("duplicate map field")
        return data

    try:
        facts = json.loads(raw, object_pairs_hook=unique)
    except ValueError as exc:
        raise SystemExit("invalid map JSON") from exc
    if facts != expected:
        raise SystemExit("repository map identity or authority drift")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    validate_map((root / "AGENTS.md").read_text(encoding="utf-8"))
    contract = json.loads(
        (root / "docs" / "security-portfolio-roadmap-contract.json").read_text(encoding="utf-8")
    )
    if contract["schema_version"] != "SecurityPortfolioLocalContract.v2":
        raise SystemExit("unsupported contract schema")
    if contract["repository_id"] != "llm-safety-playbooks":
        raise SystemExit("wrong repository owner")
    projection_path = (root / contract["vendored_projection_path"]).resolve()
    if (
        root.resolve() not in projection_path.parents
        or not projection_path.is_file()
        or projection_path.is_symlink()
    ):
        raise SystemExit("unsafe vendored projection path")
    raw = projection_path.read_bytes()
    if len(raw) != contract["public_projection_size"]:
        raise SystemExit("vendored projection size drift")
    if hashlib.sha256(raw).hexdigest() != contract["public_projection_sha256"]:
        raise SystemExit("vendored projection digest drift")
    projection = json.loads(raw)
    if projection["roadmap_version"] != contract["roadmap_version"]:
        raise SystemExit("roadmap version drift")
    if projection["source_sha256"] != contract["upstream_private_source_sha256"]:
        raise SystemExit("private source commitment drift")
    repository = next(
        item for item in projection["repositories"] if item["id"] == contract["repository_id"]
    )
    if repository["roadmap_authority"] != contract["roadmap_authority"]:
        raise SystemExit("roadmap authority drift")
    expected = [
        {"id": item["id"], "status": item["status"]}
        for item in projection["modules"]
        if item["owner"] == contract["repository_id"]
    ]
    forbidden = sorted(
        {
            claim
            for item in projection["modules"]
            if item["owner"] == contract["repository_id"]
            for claim in item["forbidden_claims"]
        }
        | {"operational_authority"}
    )
    if (
        projection["authority"] != "none"
        or contract["owned_modules"] != expected
        or contract["authority"] != "none"
    ):
        raise SystemExit("module ownership or authority drift")
    if contract["forbidden_promotions"] != forbidden:
        raise SystemExit("forbidden promotion drift")
    if any(
        projection["status_profiles"][item["status"]]["authority"] != contract["authority"]
        for item in expected
    ):
        raise SystemExit("owned module status profile promotes authority")
    document = (root / "docs" / "security-portfolio-roadmap.md").read_text(encoding="utf-8")
    if contract["roadmap_version"] not in document or "`none`" not in document:
        raise SystemExit("human contract pin drift")
    if any(
        item["id"] not in document or item["status"] not in document
        for item in contract["owned_modules"]
    ):
        raise SystemExit("human module status drift")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
