#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tek dosyada CREW-AI tarzı 3 aşamalı inceleme:
1) Code Quality, 2) DevOps, 3) Security
"""

import os, sys, json, subprocess, shlex, re, pathlib
from typing import List, Dict, Any, Optional

# ---------- Yardımcılar ----------
def sh(cmd: str, timeout: int = 300) -> str:
    try:
        return subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.CalledProcessError as e:
        return e.output
    except Exception as e:
        return f"__ERROR__ {type(e).__name__}: {e}"

def which(bin_name: str) -> bool:
    return subprocess.call(f"command -v {shlex.quote(bin_name)} >/dev/null 2>&1", shell=True) == 0

def json_safe_load(s: str) -> Any:
    try:
        return json.loads(s)
    except Exception:
        return s.strip()

def read_env_bool(name: str, default: bool=False) -> bool:
    v = os.getenv(name)
    if v is None: return default
    return v.lower() in ("1","true","yes","on")

# ---------- Git/PR bağlamı ----------
def get_base_ref() -> str:
    return os.getenv("GITHUB_BASE_REF") or "main"

def get_changed_files(base: str) -> List[str]:
    base_ref = f"origin/{base}"
    _ = sh("git fetch --all --quiet || true")
    out = sh(f"git diff --name-only {shlex.quote(base_ref)}...HEAD").strip().splitlines()
    if not out:
        out = sh("git diff --name-only HEAD~1..HEAD").strip().splitlines()
    return [f for f in out if f and os.path.exists(f)]

def get_diff_for(path: str, base: str) -> str:
    base_ref = f"origin/{base}"
    return sh(f"git diff {shlex.quote(base_ref)}...HEAD -- {shlex.quote(path)}")

def detect_languages(files: List[str]) -> List[str]:
    exts = { pathlib.Path(f).suffix.lstrip(".").lower() for f in files if "." in f }
    return sorted(exts)

def get_context() -> Dict[str, Any]:
    base = get_base_ref()
    files = get_changed_files(base)
    diffs = {}
    for p in files[:200]:
        diffs[p] = get_diff_for(p, base)[:100000]
    return {
        "base_ref": base,
        "changed_files": files,
        "languages": detect_languages(files),
        "diffs": diffs
    }

# ---------- Taramalar ----------
def run_code_quality_scans(ctx: Dict[str,Any]) -> Dict[str,Any]:
    out = {}
    if which("ruff"):
        out["ruff_json"] = sh("ruff . --output-format json || true")
    if which("mypy"):
        out["mypy_text"] = sh("mypy --hide-error-context --no-color-output || true")
    if which("npx"):
        out["eslint_json"] = sh("npx -y eslint . -f json || true")
        out["prettier_check"] = sh("npx -y prettier -c . || true")
        if os.path.exists("tsconfig.json"):
            out["tsc_text"] = sh("npx -y tsc -p tsconfig.json --noEmit || true")
    return out

def run_devops_checks(ctx: Dict[str,Any]) -> Dict[str,Any]:
    out = {"workflows": []}
    if os.path.isdir(".github/workflows"):
        out["workflows"] = [str(p) for p in pathlib.Path(".github/workflows").glob("*.yml")]
    out["docker_version"] = sh("docker -v || true")
    if which("hadolint") and os.path.exists("Dockerfile"):
        out["hadolint"] = sh("hadolint Dockerfile || true")
    else:
        out["hadolint"] = "hadolint/Dockerfile yok"
    issues = []
    if os.path.exists("Dockerfile"):
        content = pathlib.Path("Dockerfile").read_text(errors="ignore")
        if "USER " not in content: issues.append("Dockerfile non-root USER eksik olabilir")
        if "HEALTHCHECK" not in content: issues.append("HEALTHCHECK eksik")
        if not os.path.exists(".dockerignore"): issues.append(".dockerignore yok")
    out["docker_heuristics"] = issues
    return out

def run_security_suite(ctx: Dict[str,Any]) -> Dict[str,Any]:
    out = {}
    out["semgrep_json"] = sh("semgrep --config auto --json || true") if which("semgrep") else "semgrep yok"
    out["gitleaks_sarif"] = sh("gitleaks detect --no-banner -f sarif -r gitleaks.sarif || true") if which("gitleaks") else "gitleaks yok"
    out["pip_audit_json"] = sh("pip-audit -f json || true") if which("pip-audit") else None
    out["npm_audit_json"] = sh("npm audit --json || true") if which("npm") else None
    return out

# ---------- Bulgu/rapor ----------
def new_report(stage: str, score: float, summary: str, findings: List[Dict[str,Any]], metrics: Dict[str,Any]) -> Dict[str,Any]:
    return {
        "stage": stage,
        "score": score,
        "summary": summary,
        "findings": findings[:200],
        "metrics": metrics
    }

def mk_finding(_id: str, title: str, severity: str="low", file: Optional[str]=None, line: Optional[int]=None,
               rule: Optional[str]=None, evidence: Optional[str]=None, recommendation: Optional[str]=None,
               autofix_patch: Optional[str]=None) -> Dict[str,Any]:
    return {
        "id": _id, "title": title, "severity": severity,
        "file": file, "line": line, "rule": rule,
        "evidence": evidence, "recommendation": recommendation,
        "autofix_patch": autofix_patch
    }

# ---------- Skorlayıcılar ----------
def score_code_quality(scans: Dict[str,Any]) -> float:
    score = 100.0
    ruff = json_safe_load(scans.get("ruff_json","[]"))
    if isinstance(ruff, list):
        score -= min(len(ruff)*1.5, 40)
    mypy = scans.get("mypy_text","")
    if "error:" in mypy:
        score -= min(mypy.count("error:")*2, 30)
    eslint = json_safe_load(scans.get("eslint_json","[]"))
    if isinstance(eslint, list):
        total = sum(len(f.get("messages",[])) for f in eslint)
        score -= min(total*1.0, 30)
    return max(0.0, round(score,1))

def score_devops(checks: Dict[str,Any]) -> float:
    score = 100.0
    hadolint = checks.get("hadolint","")
    if isinstance(hadolint,str) and "DL" in hadolint:
        dl = len(re.findall(r"\\bDL\\d{3}\\b", hadolint))
        score -= min(dl*2, 40)
    heur = checks.get("docker_heuristics",[])
    score -= min(len(heur)*8, 30)
    if not checks.get("workflows"):
        score -= 10
    return max(0.0, round(score,1))

def score_security(sec: Dict[str,Any]) -> float:
    score = 100.0
    sem = json_safe_load(sec.get("semgrep_json","{}"))
    if isinstance(sem, dict):
        score -= min(len(sem.get("results", []))*2, 50)
    sarif_txt = sec.get("gitleaks_sarif","")
    if isinstance(sarif_txt,str) and ("\"level\":\"error\"" in sarif_txt or "\"ruleId\":\"Gitleaks" in sarif_txt):
        cnt = sarif_txt.count("\"level\":\"error\"")
        score -= min(max(cnt,1)*15, 45)
    pip_audit = json_safe_load(sec.get("pip_audit_json","[]"))
    if isinstance(pip_audit, list):
        score -= min(len(pip_audit)*3, 45)
    npm_audit = json_safe_load(sec.get("npm_audit_json","{}"))
    if isinstance(npm_audit, dict):
        adv = npm_audit.get("vulnerabilities") or {}
        total = sum(int(adv.get(k,0)) for k in ["low","moderate","high","critical"])
        score -= min(total*1.0, 45)
    return max(0.0, round(score,1))

# ---------- LLM özetleyici ----------
def llm_summarize(title: str, bullets: List[str]) -> str:
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        return f"{title}: " + "; ".join(bullets[:8])
    try:
        import requests
        prompt = f"Başlık: {title}\\nMaddeler:\\n- " + "\\n- ".join(bullets[:30]) + "\\n\\nMaksimum 4 cümlede teknik, uygulanabilir özet yaz."
        resp = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {api_key}", "Content-Type":"application/json"},
            json={
                "model": "gpt-4o-mini",
                "messages": [
                    {"role":"system","content":"Kısa, teknik ve uygulanabilir özetler yaz."},
                    {"role":"user","content": prompt}
                ],
                "temperature": 0.2,
                "max_tokens": 180
            }, timeout=45
        )
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return f"{title}: " + "; ".join(bullets[:8])

# ---------- Ajan aşamaları ----------
def stage_code_quality(ctx: Dict[str,Any]) -> Dict[str,Any]:
    scans = run_code_quality_scans(ctx)
    findings: List[Dict[str,Any]] = []
    ruff = json_safe_load(scans.get("ruff_json","[]"))
    if isinstance(ruff, list):
        for i, item in enumerate(ruff[:200]):
            findings.append(mk_finding(
                _id=f"CQ-RUFF-{i+1}",
                title=item.get("message","Ruff uyarısı"),
                severity="low" if str(item.get("code",""))[:1] == "E" else "info",
                file=item.get("filename"),
                line=(item.get("location",{}) or {}).get("row"),
                rule=f"ruff:{item.get('code')}",
                evidence=item.get("message"),
                recommendation="İlgili ruff kuralına göre düzeltin"
            ))
    eslint = json_safe_load(scans.get("eslint_json","[]"))
    if isinstance(eslint, list):
        for f in eslint[:100]:
            for j, msg in enumerate(f.get("messages",[])[:50]):
                sev = {1:"low",2:"medium"}.get(msg.get("severity",1),"low")
                findings.append(mk_finding(
                    _id=f"CQ-ESL-{j+1}-{pathlib.Path(f.get('filePath','_')).name}",
                    title=msg.get("message","ESLint uyarısı"),
                    severity=sev,
                    file=f.get("filePath"),
                    line=msg.get("line"),
                    rule=f"eslint:{msg.get('ruleId')}",
                    recommendation="ESLint kuralına uyum sağlayın"
                ))
    metrics = {"lint_errors": len(findings), "languages": ctx.get("languages",[])}
    score = score_code_quality(scans)
    bullets = [f"{len(findings)} bulgu", f"diller: {', '.join(metrics['languages']) or '-'}"]
    summary = llm_summarize("Code Quality Özeti", bullets)
    return new_report("code_quality", score, summary, findings, metrics)

def stage_devops(ctx: Dict[str,Any], prev: Dict[str,Any]) -> Dict[str,Any]:
    checks = run_devops_checks(ctx)
    findings: List[Dict[str,Any]] = []
    hadolint = checks.get("hadolint","")
    for i, line in enumerate(hadolint.splitlines()[:200]):
        m = re.search(r"(DL\\d{3})", line)
        if m:
            rule = m.group(1)
            fm = re.search(r"^(.+?):(\\d+)", line)
            file_v = fm.group(1) if fm else "Dockerfile"
            line_v = int(fm.group(2)) if (fm and fm.group(2).isdigit()) else None
            findings.append(mk_finding(
                _id=f"DV-HDL-{i+1}", title=f"Hadolint {rule}", severity="medium",
                file=file_v, line=line_v, rule=f"hadolint:{rule}",
                evidence=line, recommendation="İlgili hadolint kuralına göre düzenleyin"
            ))
    for i, issue in enumerate(checks.get("docker_heuristics",[])[:50]):
        findings.append(mk_finding(
            _id=f"DV-HEU-{i+1}", title="Dockerfile heuristics",
            severity="low", file="Dockerfile", rule="docker:heuristic",
            evidence=issue, recommendation="Docker en iyi uygulamalarına uyun"
        ))
    if not checks.get("workflows"):
        findings.append(mk_finding(
            _id="DV-CI-1", title="CI workflow eksik", severity="medium",
            file=".github/workflows", rule="ci:missing",
            recommendation="En az bir build/test workflow ekleyin"
        ))
    metrics = {"workflows": checks.get("workflows",[]),
               "hadolint_rules\": len([f for f in findings if str(f.get(\"rule\",\"\")) and str(f.get(\"rule\",\"\"))" ]}
    score = score_devops(checks)
    bullets = [f"{len(findings)} devops bulgusu", f\"workflows: {len(metrics['workflows'])}\"]
    summary = llm_summarize(\"DevOps Özeti\", bullets)
    return new_report(\"devops\", score, summary, findings, metrics)

def stage_security(ctx: Dict[str,Any], prev: Dict[str,Any]) -> Dict[str,Any]:
    sec = run_security_suite(ctx)
    findings: List[Dict[str,Any]] = []
    sem = json_safe_load(sec.get(\"semgrep_json\",\"{}\"))\n    if isinstance(sem, dict):\n        for i, r in enumerate((sem.get(\"results\") or [])[:200]):\n            sev = (r.get(\"extra\",{}).get(\"severity\") or \"LOW\").lower()\n            map_sev = {\"info\":\"info\",\"warning\":\"low\",\"low\":\"low\",\"medium\":\"medium\",\"error\":\"high\",\"high\":\"high\",\"critical\":\"critical\"}\n            findings.append(mk_finding(\n                _id=f\"SEC-SG-{i+1}\", title=r.get(\"check_id\",\"semgrep\"),\n                severity=map_sev.get(sev,\"low\"), file=r.get(\"path\"),\n                line=(r.get(\"start\",{}) or {}).get(\"line\"), rule=f\"semgrep:{r.get('check_id')}\",\n                evidence=(r.get(\"extra\",{}) or {}).get(\"message\"),\n                recommendation=\"Semgrep bulgusuna göre düzeltme uygulayın\"\n            ))\n    # Gitleaks, pip-audit, npm audit benzer şekilde...\n    score = score_security(sec)\n    bullets = [f\"{len(findings)} güvenlik bulgusu\"]\n    summary = llm_summarize(\"Security Özeti\", bullets)\n    return new_report(\"security\", score, summary, findings, {})\n\n# ---------- Orkestrasyon ----------\ndef gate_status(cq: Dict[str,Any], dv: Dict[str,Any], sec: Dict[str,Any]) -> str:\n    if cq.get(\"score\",0) < 60: return \"block-merge\"\n    if dv.get(\"score\",0) < 60: return \"needs-devops-fix\"\n    for f in sec.get(\"findings\",[]):\n        if f.get(\"severity\") in (\"high\",\"critical\"):\n            return \"block-merge\"\n    return \"ok\"\n\ndef run_pipeline() -> Dict[str,Any]:\n    ctx = get_context()\n    cq = stage_code_quality(ctx)\n    if cq[\"score\"] < 70 and read_env_bool(\"STRICT_GATE\", True):\n        dv = {\"stage\":\"devops\",\"skipped\":True,\"reason\":\"code_quality<70\"}\n        sec = {\"stage\":\"security\",\"skipped\":True,\"reason\":\"code_quality<70\"}\n        return {\"code_quality\": cq, \"devops\": dv, \"security\": sec, \"gate\": \"blocked\"}\n    dv = stage_devops(ctx, cq)\n    sec = stage_security(ctx, dv)\n    return {\"code_quality\": cq, \"devops\": dv, \"security\": sec, \"gate\": gate_status(cq, dv, sec)}\n\nif __name__ == \"__main__\":\n    print(json.dumps(run_pipeline(), ensure_ascii=False, indent=2))\n```  \n\n---\n👉 Bu kodu **tek parça olarak `app.py` içine yapıştır**.  \nSonra lokalde test etmek için:  \n```bash\npython app.py | head -n 50\n```  \nJSON çıktısı görmen lazım.  

İstersen sana bu dosyanın daha **kısa bir minimal versiyonunu** da çıkarabilirim, sadece lint + basit skor yapan. İstiyor musun?
