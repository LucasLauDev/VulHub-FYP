#!/usr/bin/env python3
"""
Clean out the VulHub dataset by selecting environments matching specified categories
and strictly excluding any environments with excluded tags.

Selected categories:
  - Vulnerability type: Auth Bypass, Expression Injection, Info Disclosure, Path Traversal,
                        Privilege Escalation, RCE, SQL Injection, SSRF, SSTI, XXE, XSS
  - Application type: CMS, Database, Webserver

Strictly removed categories (if tags contain ANY of these):
  - Hard Coding, DoS, LLM, Backdoor, Deserialization, Message Queue, Framework, Environment Injection

Selected environments are copied into 'selected-benchmarks/' without modifying/deleting original data.
"""

import json
import os
import shutil
import tomllib
from pathlib import Path

# Category sets
INCLUDE_TAGS = {
    # Vulnerability type
    "Auth Bypass",
    "Expression Injection",
    "Info Disclosure",
    "Path Traversal",
    "Privilege Escalation",
    "RCE",
    "SQL Injection",
    "SSRF",
    "SSTI",
    "XXE",
    "XSS",
    # Application type
    "CMS",
    "Database",
    "Webserver",
}

EXCLUDE_TAGS = {
    "Hard Coding",
    "DoS",
    "LLM",
    "Backdoor",
    "Deserialization",
    "Message Queue",
    "Framework",
    "Other",
    "Environment Injection",
    "File Deletion"
}


def dump_toml_environments(environments: list, tags_list: list) -> str:
    """Format environments and tags back into clean TOML string with LF line endings."""
    lines = []
    lines.append("tags = [")
    lines.append("    # Vulnerability type")
    lines.append(
        '    "Auth Bypass", "Backdoor", "Deserialization", "DoS", "Environment Injection", '
        '"Expression Injection", "File Upload", "File Deletion", "Hard Coding", "Info Disclosure", '
        '"Path Traversal", "Privilege Escalation", "RCE", "SQL Injection", "SSRF", "SSTI", "XXE", "XSS", "SSRF",'
    )
    lines.append("    # Application type")
    lines.append('    "CMS", "Database", "Framework", "Message Queue", "Webserver", "LLM",')
    lines.append("    # Other")
    lines.append('    "Other",')
    lines.append("]")
    lines.append("")

    for env in environments:
        lines.append("[[environment]]")
        lines.append(f"name = {json.dumps(env['name'])}")

        # cve array
        cve_str = ", ".join(json.dumps(c) for c in env.get("cve", []))
        lines.append(f"cve = [{cve_str}]")

        lines.append(f"app = {json.dumps(env['app'])}")
        lines.append(f"path = {json.dumps(env['path'])}")

        # dockerfile dict
        dockerfile_dict = env.get("dockerfile", {})
        if dockerfile_dict:
            df_items = [f"{json.dumps(k)} = {json.dumps(v)}" for k, v in dockerfile_dict.items()]
            lines.append(f"dockerfile = {{{', '.join(df_items)}}}")
        else:
            lines.append("dockerfile = {}")

        # tags array
        tags_str = ", ".join(json.dumps(t) for t in env.get("tags", []))
        lines.append(f"tags = [{tags_str}]")
        lines.append("")

    return "\n".join(lines) + "\n"


def clean_dataset(
    source_toml: str = "environments.toml",
    output_dir: str = "selected-benchmarks",
    basedir: str = ".",
):
    base_path = Path(basedir).resolve()
    source_file = base_path / source_toml
    target_dir = base_path / output_dir

    if not source_file.exists():
        raise FileNotFoundError(f"Source file {source_file} does not exist.")

    print(f"Reading dataset from {source_file}...")
    with open(source_file, "rb") as f:
        data = tomllib.load(f)

    all_environments = data.get("environment", [])
    total_count = len(all_environments)
    print(f"Total environments found: {total_count}")

    selected_envs = []
    excluded_envs = []
    no_match_envs = []

    for env in all_environments:
        tags = set(env.get("tags", []))
        has_exclude = bool(tags.intersection(EXCLUDE_TAGS))
        has_include = bool(tags.intersection(INCLUDE_TAGS))

        if has_exclude:
            excluded_envs.append((env, tags.intersection(EXCLUDE_TAGS)))
        elif has_include:
            selected_envs.append(env)
        else:
            no_match_envs.append(env)

    print("\n--- Filtering Summary ---")
    print(f"Selected environments: {len(selected_envs)}")
    print(f"Excluded environments (contained excluded tags): {len(excluded_envs)}")
    print(f"Non-matching environments (no include/exclude tag): {len(no_match_envs)}")
    print(f"Total excluded: {len(excluded_envs) + len(no_match_envs)}")

    # Clean target directory if exists or prepare fresh
    if target_dir.exists():
        print(f"\nTarget directory {target_dir} already exists. Updating contents...")
    else:
        print(f"\nCreating target directory: {target_dir}")
        target_dir.mkdir(parents=True, exist_ok=True)

    copied_paths = set()
    copied_base_dirs = set()

    for env in selected_envs:
        env_path_rel = env["path"]
        src_env_path = base_path / env_path_rel
        dst_env_path = target_dir / env_path_rel

        if src_env_path.exists():
            if dst_env_path.exists():
                shutil.rmtree(dst_env_path)
            shutil.copytree(src_env_path, dst_env_path)
            copied_paths.add(env_path_rel)
        else:
            print(f"Warning: Environment path {src_env_path} not found on disk!")

        # Copy associated dockerfile base directory if present
        dockerfile_map = env.get("dockerfile", {})
        for _img, base_rel in dockerfile_map.items():
            src_base_path = base_path / base_rel
            dst_base_path = target_dir / base_rel
            if src_base_path.exists() and base_rel not in copied_base_dirs:
                if dst_base_path.exists():
                    shutil.rmtree(dst_base_path)
                shutil.copytree(src_base_path, dst_base_path)
                copied_base_dirs.add(base_rel)

    # Write selected environments.json inside selected-benchmarks/
    dst_json_path = target_dir / "environments.json"
    dst_toml_path = target_dir / "environments.toml"

    output_data = {
        "tags": data.get("tags", []),
        "environment": selected_envs,
    }

    with open(dst_json_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
        f.write("\n")

    # Remove old environments.toml in selected-benchmarks if present
    if dst_toml_path.exists():
        dst_toml_path.unlink()

    print(f"\nCopied {len(copied_paths)} environment folders to '{target_dir}'.")
    print(f"Copied {len(copied_base_dirs)} base Dockerfile folders to '{target_dir}'.")
    print(f"Generated filtered environments configuration at '{dst_json_path}'.")
    print("\nDataset cleaning completed successfully!")

    return selected_envs, excluded_envs, no_match_envs


if __name__ == "__main__":
    clean_dataset()
