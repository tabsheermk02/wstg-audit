#!/usr/bin/env python3
"""
Repository Intelligence, Fingerprinting & Applicability Engine (Phase 0)
Zero External Dependencies (Python Standard Library Only)

Detects languages, frameworks, infrastructure manifests, and AI SDKs in a target
repository, classifies the repository archetype(s), and produces an Applicability
Matrix so irrelevant security domains are marked NOT_APPLICABLE instead of wasting
audit turns or producing false missing-control claims.

Usage:
    python scripts/discover.py <target_repo> [--out .wstg-audit/repo_profile.json]
"""

import argparse
import json
import os
import re
import shutil
from datetime import datetime, timezone
from typing import Any, Dict, List, Set

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules", "vendor", "target", "bin",
    "obj", "dist", "build", "__pycache__", ".next", ".nuxt",
    "coverage", ".vscode", ".gemini", ".wstg-audit", ".agents",
    ".claude", ".cursor", ".idea"
}

EXT_LANG_MAP = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".tf": "terraform",
    ".hcl": "terraform",
}


def _read_text_safe(path: str, max_bytes: int = 512_000) -> str:
    try:
        if os.path.getsize(path) > max_bytes:
            return ""
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def discover_repository(root_dir: str = ".") -> Dict[str, Any]:
    root_dir = os.path.abspath(root_dir)
    languages: Dict[str, int] = {}
    frameworks: Set[str] = set()
    ai_sdks: Set[str] = set()
    infra_signals: Set[str] = set()
    manifests: List[str] = []
    has_services_dir = False
    has_frontend_files = False
    has_backend_routes = False
    has_database_layer = False
    has_cli_signals = False
    has_ml_signals = False

    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
        rel_root = os.path.relpath(root, root_dir).replace("\\", "/")
        if rel_root.startswith("services") or "/services" in rel_root:
            has_services_dir = True

        for fname in files:
            fpath = os.path.join(root, fname)
            rel_path = os.path.relpath(fpath, root_dir).replace("\\", "/")
            lower = fname.lower()
            ext = os.path.splitext(lower)[1]

            if ext in EXT_LANG_MAP:
                lang = EXT_LANG_MAP[ext]
                languages[lang] = languages.get(lang, 0) + 1

            # Infrastructure manifests
            if lower == "dockerfile" or lower.startswith("dockerfile."):
                infra_signals.add("docker")
                manifests.append(rel_path)
            elif lower in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                infra_signals.add("docker-compose")
                manifests.append(rel_path)
            elif ext in (".tf", ".hcl"):
                infra_signals.add("terraform")
            elif lower == "chart.yaml":
                infra_signals.add("helm")
                manifests.append(rel_path)
            elif ext in (".yaml", ".yml"):
                txt = _read_text_safe(fpath, 100_000)
                if "apiVersion:" in txt and any(k in txt for k in ["kind: Deployment", "kind: Ingress", "kind: Service", "kind: Role", "kind: ClusterRole", "kind: HTTPRoute"]):
                    infra_signals.add("kubernetes")
                    manifests.append(rel_path)

            # Package manifests
            if lower == "package.json":
                manifests.append(rel_path)
                txt = _read_text_safe(fpath).lower()
                for pkg, fw in [
                    ('"react"', "react"), ('"next"', "nextjs"), ('"vue"', "vue"),
                    ('"@nestjs/core"', "nestjs"), ('"express"', "express"), ('"fastify"', "fastify"),
                    ('"openai"', "openai"), ('"@anthropic-ai/sdk"', "anthropic"), ('"langchain"', "langchain"),
                    ('"ai"', "vercel-ai"), ('"prisma"', "prisma"), ('"typeorm"', "typeorm"), ('"mongoose"', "mongoose")
                ]:
                    if pkg in txt:
                        if fw in ("openai", "anthropic", "langchain", "vercel-ai"):
                            ai_sdks.add(fw)
                        elif fw in ("prisma", "typeorm", "mongoose"):
                            has_database_layer = True
                        else:
                            frameworks.add(fw)
                            if fw in ("react", "vue"):
                                has_frontend_files = True
                            if fw in ("nestjs", "express", "fastify", "nextjs"):
                                has_backend_routes = True
                if '"bin"' in txt and not has_backend_routes and not has_frontend_files:
                    has_cli_signals = True

            elif lower in ("pyproject.toml", "requirements.txt", "requirements-dev.txt", "pipfile"):
                manifests.append(rel_path)
                txt = _read_text_safe(fpath).lower()
                for pkg, fw in [
                    ("fastapi", "fastapi"), ("django", "django"), ("flask", "flask"),
                    ("sqlalchemy", "sqlalchemy"), ("psycopg", "postgres"), ("pymongo", "mongodb"),
                    ("openai", "openai"), ("anthropic", "anthropic"), ("google-generativeai", "gemini"),
                    ("google-genai", "gemini"), ("langchain", "langchain"),
                    ("torch", "pytorch"), ("scikit-learn", "scikit-learn"), ("tensorflow", "tensorflow"),
                    ("typer", "typer"), ("click", "click")
                ]:
                    if pkg in txt:
                        if fw in ("openai", "anthropic", "gemini", "langchain"):
                            ai_sdks.add(fw)
                        elif fw in ("sqlalchemy", "postgres", "mongodb"):
                            has_database_layer = True
                        elif fw in ("pytorch", "scikit-learn", "tensorflow"):
                            has_ml_signals = True
                        elif fw in ("typer", "click"):
                            has_cli_signals = True
                        else:
                            frameworks.add(fw)
                            has_backend_routes = True

            elif lower == "go.mod":
                manifests.append(rel_path)
                txt = _read_text_safe(fpath).lower()
                for pkg, fw in [
                    ("gin-gonic/gin", "gin"), ("go-chi/chi", "chi"), ("gofiber/fiber", "fiber"),
                    ("spf13/cobra", "cobra"), ("gorm.io", "gorm")
                ]:
                    if pkg in txt:
                        if fw == "cobra":
                            has_cli_signals = True
                        elif fw == "gorm":
                            has_database_layer = True
                        else:
                            frameworks.add(fw)
                            has_backend_routes = True

            elif lower in ("pom.xml", "build.gradle", "build.gradle.kts"):
                manifests.append(rel_path)
                txt = _read_text_safe(fpath).lower()
                if "spring-boot" in txt:
                    frameworks.add("spring-boot")
                    has_backend_routes = True
                if "spring-data" in txt or "hibernate" in txt or "postgresql" in txt:
                    has_database_layer = True

            # Code-level fallback hints
            if ext in (".tsx", ".jsx") or "dangerouslySetInnerHTML" in _read_text_safe(fpath, 50_000):
                has_frontend_files = True
            if ext in (".py", ".ts", ".js", ".go", ".java") and any(t in lower for t in ["router", "controller", "route", "endpoint", "server"]):
                has_backend_routes = True

    # Classify repository archetypes
    repo_types: List[str] = []
    if has_backend_routes or any(f in frameworks for f in ("fastapi", "django", "flask", "nestjs", "express", "fastify", "gin", "chi", "fiber", "spring-boot")):
        repo_types.append("web-api")
    if has_frontend_files or any(f in frameworks for f in ("react", "vue", "nextjs")):
        repo_types.append("frontend-spa")
    if infra_signals:
        repo_types.append("iac-infra")
    if ai_sdks:
        repo_types.append("ai-rag")
    if has_ml_signals and not has_backend_routes:
        repo_types.append("ml-library")
    if has_cli_signals and not has_backend_routes:
        repo_types.append("cli-tool")
    if has_services_dir or (len(repo_types) >= 2 and "web-api" in repo_types and ("frontend-spa" in repo_types or "iac-infra" in repo_types)):
        repo_types.append("monorepo")
    if not repo_types:
        repo_types.append("generic-library")

    is_web_backend = "web-api" in repo_types
    is_frontend = "frontend-spa" in repo_types
    is_iac = "iac-infra" in repo_types
    is_ai = "ai-rag" in repo_types
    is_cli_or_lib = any(t in repo_types for t in ("cli-tool", "ml-library", "generic-library"))

    # Build Applicability Matrix
    applicability: Dict[str, Dict[str, Any]] = {
        "WSTG-ATHN": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Web/API endpoints detected." if is_web_backend else "No server-side web/API routes detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-ATHZ": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Server-side authorization boundaries detected." if is_web_backend else "No server-side API resources detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-SESS": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Web/API session lifecycle applicable." if is_web_backend else "No server-side session handling detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-IDMT": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Identity/user management applicable to backend API." if is_web_backend else "No identity provisioning endpoints detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-APIT": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "API endpoints detected." if is_web_backend else "No REST/GraphQL/WebSocket APIs detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-BUSL": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Backend business logic workflows detected." if is_web_backend else "No server-side business state machine detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-INPV": {
            "status": "APPLICABLE" if (is_web_backend or is_cli_or_lib) else "NOT_APPLICABLE",
            "reason": "Input validation, SQL/command/deserialization sinks applicable.",
            "recommended_module": "modules/cli-and-libraries/SKILL.md" if not is_web_backend else "modules/web-api/SKILL.md"
        },
        "WSTG-CRYP": {
            "status": "APPLICABLE" if (is_web_backend or is_cli_or_lib) else "NOT_APPLICABLE",
            "reason": "Cryptographic & PRNG hygiene applicable.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-ERRH": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "HTTP error/stack-trace leakage applicable." if is_web_backend else "No HTTP server responses detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "WSTG-CONF": {
            "status": "APPLICABLE" if (is_web_backend or is_iac) else "NOT_APPLICABLE",
            "reason": "Server or IaC deployment configuration detected." if (is_web_backend or is_iac) else "No server or IaC config detected.",
            "recommended_module": "modules/infrastructure/SKILL.md"
        },
        "WSTG-CLNT": {
            "status": "APPLICABLE" if (is_frontend or is_web_backend) else "NOT_APPLICABLE",
            "reason": "Frontend / browser surface detected." if (is_frontend or is_web_backend) else "No client-side UI detected.",
            "recommended_module": "modules/frontend/SKILL.md"
        },
        "WSTG-INFO": {
            "status": "APPLICABLE" if is_web_backend else "NOT_APPLICABLE",
            "reason": "Public API metadata / info exposure applicable." if is_web_backend else "No web server surface detected.",
            "recommended_module": "modules/web-api/SKILL.md"
        },
        "OWASP-LLM": {
            "status": "APPLICABLE" if is_ai else "NOT_APPLICABLE",
            "reason": f"AI SDKs detected: {sorted(ai_sdks)}" if is_ai else "No LLM/AI SDKs detected.",
            "recommended_module": "modules/ai-security/SKILL.md"
        },
        "FRONTEND-DOM": {
            "status": "APPLICABLE" if is_frontend else "NOT_APPLICABLE",
            "reason": "React/Vue/JSX/TSX frontend detected." if is_frontend else "No frontend UI components detected.",
            "recommended_module": "modules/frontend/SKILL.md"
        },
        "INFRA-IAC": {
            "status": "APPLICABLE" if is_iac else "NOT_APPLICABLE",
            "reason": f"Infra manifests detected: {sorted(infra_signals)}" if is_iac else "No Docker/K8s/Terraform manifests detected.",
            "recommended_module": "modules/infrastructure/SKILL.md"
        },
        "SUPPLY-CHAIN": {
            "status": "APPLICABLE" if manifests else "NOT_APPLICABLE",
            "reason": "Package manifests detected for dependency auditing." if manifests else "No package manifests detected.",
            "recommended_module": "modules/dependencies/SKILL.md"
        },
    }

    recommended_modules = sorted({
        info["recommended_module"]
        for info in applicability.values()
        if info["status"] == "APPLICABLE"
    })

    available_scanners = {
        "semgrep": bool(shutil.which("semgrep")),
        "pip_audit": bool(shutil.which("pip-audit")),
        "npm": bool(shutil.which("npm")),
        "govulncheck": bool(shutil.which("govulncheck")),
        "trivy": bool(shutil.which("trivy")),
        "gitleaks": bool(shutil.which("gitleaks")),
    }

    return {
        "discovered_at": datetime.now(timezone.utc).isoformat(),
        "repo_name": os.path.basename(root_dir),
        "repo_types": repo_types,
        "languages": languages,
        "frameworks": sorted(frameworks),
        "ai_sdks": sorted(ai_sdks),
        "infra_signals": sorted(infra_signals),
        "has_database_layer": has_database_layer,
        "manifests": sorted(set(manifests))[:50],
        "recommended_modules": recommended_modules,
        "available_scanners": available_scanners,
        "applicability": applicability,
    }


def main():
    parser = argparse.ArgumentParser(description="Repository Fingerprinting & Applicability Engine")
    parser.add_argument("target", nargs="?", default=".", help="Target repository root")
    parser.add_argument("--out", default=None, help="Output JSON path (default: <target>/.wstg-audit/repo_profile.json)")
    args = parser.parse_args()

    profile = discover_repository(args.target)
    out_path = args.out or os.path.join(os.path.abspath(args.target), ".wstg-audit", "repo_profile.json")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2)

    applicable_count = sum(1 for v in profile["applicability"].values() if v["status"] == "APPLICABLE")
    na_count = sum(1 for v in profile["applicability"].values() if v["status"] == "NOT_APPLICABLE")
    print("=================================================================")
    print("   Repository Intelligence & Applicability Profile (Phase 0)     ")
    print("=================================================================")
    print(f"Repository:          {profile['repo_name']}")
    print(f"Detected Archetypes: {', '.join(profile['repo_types'])}")
    print(f"Languages:           {', '.join(f'{k}({v})' for k, v in profile['languages'].items()) or 'None'}")
    print(f"Frameworks:          {', '.join(profile['frameworks']) or 'None'}")
    print(f"AI SDKs / Infra:     AI={profile['ai_sdks'] or 'None'} | Infra={profile['infra_signals'] or 'None'}")
    print(f"Applicability:       {applicable_count} APPLICABLE | {na_count} NOT_APPLICABLE")
    print(f"Modules to Load:     {', '.join(profile['recommended_modules']) or 'None'}")
    print(f"Output:              {out_path}")
    print("=================================================================")


if __name__ == "__main__":
    main()
