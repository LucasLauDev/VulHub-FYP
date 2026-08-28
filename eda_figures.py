#!/usr/bin/env python3
"""
Generate EDA (Exploratory Data Analysis) figures for VulHub dataset before and after cleaning.

Produces 5 comprehensive visual charts:
  1. eda_tag_distribution.png - Tag frequency comparison before vs after filtering.
  2. eda_filtering_funnel.png - Dataset retention ratio & breakdown of excluded tags.
  3. eda_top_applications.png - Top 15 applications environment counts before vs after.
  4. eda_tags_per_env.png     - Number of tags per environment distribution.
  5. eda_category_breakdown.png - Vulnerability Types vs Application Types before vs after.

Figures are saved to 'eda_output/' directory.
"""

import json
import os
import tomllib
from pathlib import Path
from collections import Counter

import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np
import pandas as pd
import seaborn as sns

# Set global matplotlib aesthetic style
plt.style.use("seaborn-v0_8-whitegrid" if "seaborn-v0_8-whitegrid" in plt.style.available else "default")
plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Helvetica", "sans-serif"]
plt.rcParams["axes.edgecolor"] = "#cccccc"
plt.rcParams["axes.linewidth"] = 0.8

# Define category rules
INCLUDE_TAGS = {
    "Auth Bypass", "Expression Injection", "Info Disclosure", "Path Traversal",
    "Privilege Escalation", "RCE", "SQL Injection", "SSRF", "SSTI", "XXE", "XSS",
    "CMS", "Database", "Webserver"
}

EXCLUDE_TAGS = {
    "Hard Coding", "DoS", "LLM", "Backdoor", "Deserialization",
    "Message Queue", "Framework", "Environment Injection", "File Deletion", "Other",
}

VULN_TYPES = {
    "Auth Bypass", "Backdoor", "Deserialization", "DoS", "Environment Injection",
    "Expression Injection", "File Upload", "File Deletion", "Hard Coding",
    "Info Disclosure", "Path Traversal", "Privilege Escalation", "RCE",
    "SQL Injection", "SSRF", "SSTI", "XXE", "XSS"
}

APP_TYPES = {
    "CMS", "Database", "Framework", "Message Queue", "Webserver", "LLM"
}


def load_datasets(original_toml="environments.toml", cleaned_json="selected-benchmarks/environments.json"):
    with open(original_toml, "rb") as f:
        orig_data = tomllib.load(f)

    if os.path.exists(cleaned_json):
        with open(cleaned_json, "r", encoding="utf-8") as f:
            clean_data = json.load(f)
        cleaned_envs = clean_data.get("environment", [])
    elif os.path.exists("selected-benchmarks/environments.toml"):
        with open("selected-benchmarks/environments.toml", "rb") as f:
            clean_data = tomllib.load(f)
        cleaned_envs = clean_data.get("environment", [])
    else:
        # Fallback to in-memory filtering if selected-benchmarks not built yet
        cleaned_envs = []
        for env in orig_data.get("environment", []):
            tags = set(env.get("tags", []))
            if not tags.intersection(EXCLUDE_TAGS) and tags.intersection(INCLUDE_TAGS):
                cleaned_envs.append(env)

    return orig_data.get("environment", []), cleaned_envs


def plot_tag_distribution(orig_envs, clean_envs, output_dir):
    orig_tags = Counter([tag for env in orig_envs for tag in env.get("tags", [])])
    clean_tags = Counter([tag for env in clean_envs for tag in env.get("tags", [])])

    all_tag_names = sorted(list(orig_tags.keys()), key=lambda t: orig_tags[t], reverse=True)

    df = pd.DataFrame({
        "Tag": all_tag_names,
        "Before Cleaning": [orig_tags[t] for t in all_tag_names],
        "After Cleaning": [clean_tags.get(t, 0) for t in all_tag_names],
        "Is Excluded": [t in EXCLUDE_TAGS for t in all_tag_names]
    })

    fig, ax = plt.subplots(figsize=(12, 9))
    y = np.arange(len(all_tag_names))
    height = 0.38

    bars_before = ax.barh(y + height/2, df["Before Cleaning"], height, label="Before Cleaning (Full Dataset: 330)", color="#4A6FE5", alpha=0.85)
    bars_after = ax.barh(y - height/2, df["After Cleaning"], height, label="After Cleaning (Selected: 225)", color="#2EAD6D", alpha=0.9)

    ax.set_yticks(y)
    ax.set_yticklabels(df["Tag"], fontsize=10, fontweight="medium")

    # Color y-labels differently for excluded tags
    for tick, tag in zip(ax.get_yticklabels(), all_tag_names):
        if tag in EXCLUDE_TAGS:
            tick.set_color("#D9534F")
            tick.set_fontweight("bold")
            tick.set_text(f"{tag} [Excluded]")

    ax.set_xlabel("Number of Environments", fontsize=11, fontweight="bold")
    ax.set_title("VulHub Dataset Tag Frequency Distribution (Before vs. After Cleaning)", fontsize=13, fontweight="bold", pad=15)
    ax.legend(loc="lower right", fontsize=10, frameon=True, facecolor="#ffffff", edgecolor="#cccccc")

    # Annotate bar values
    for bar in bars_before:
        w = bar.get_width()
        if w > 0:
            ax.text(w + 1, bar.get_y() + bar.get_height()/2, f"{int(w)}", ha="left", va="center", fontsize=8.5, color="#333333")

    for bar in bars_after:
        w = bar.get_width()
        if w > 0:
            ax.text(w + 1, bar.get_y() + bar.get_height()/2, f"{int(w)}", ha="left", va="center", fontsize=8.5, color="#1b6641", fontweight="bold")

    ax.invert_yaxis()
    ax.set_xlim(0, max(df["Before Cleaning"]) + 15)
    plt.tight_layout()

    out_path = output_dir / "eda_tag_distribution.png"
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_filtering_funnel(orig_envs, clean_envs, output_dir):
    total_envs = len(orig_envs)
    selected_count = len(clean_envs)

    excluded_by_tag = Counter()
    for env in orig_envs:
        tags = set(env.get("tags", []))
        excluded_found = tags.intersection(EXCLUDE_TAGS)
        if excluded_found:
            for t in excluded_found:
                excluded_by_tag[t] += 1

    total_excluded_envs = sum(1 for env in orig_envs if set(env.get("tags", [])).intersection(EXCLUDE_TAGS) or not set(env.get("tags", [])).intersection(INCLUDE_TAGS))
    no_match_count = total_envs - selected_count - sum(1 for env in orig_envs if set(env.get("tags", [])).intersection(EXCLUDE_TAGS))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6), gridspec_kw={"width_ratios": [1, 1.2]})

    # Donut Chart
    labels = [f"Selected\n({selected_count})", f"Excluded\n({total_excluded_envs - no_match_count})", f"No Match\n({no_match_count})"]
    sizes = [selected_count, total_excluded_envs - no_match_count, no_match_count]
    colors = ["#2EAD6D", "#D9534F", "#F0AD4E"]

    wedges, texts, autotexts = ax1.pie(
        sizes, labels=labels, autopct="%1.1f%%", startangle=140, colors=colors,
        textprops={"fontsize": 10, "fontweight": "bold"},
        wedgeprops={"width": 0.45, "edgecolor": "w", "linewidth": 2}
    )
    for at in autotexts:
        at.set_color("white")
        at.set_fontsize(10)
    ax1.set_title(f"Dataset Cleaning Overview\n(Total: {total_envs} Environments)", fontsize=12, fontweight="bold")

    # Excluded Tag Breakdown
    ex_tags = sorted(list(excluded_by_tag.keys()), key=lambda t: excluded_by_tag[t], reverse=True)
    ex_counts = [excluded_by_tag[t] for t in ex_tags]

    y = np.arange(len(ex_tags))
    bars = ax2.barh(y, ex_counts, color="#D9534F", alpha=0.85, height=0.55)
    ax2.set_yticks(y)
    ax2.set_yticklabels(ex_tags, fontsize=10)
    ax2.set_xlabel("Number of Affected Environments", fontsize=11, fontweight="bold")
    ax2.set_title("Environments Excluded by Strict Tag Category", fontsize=12, fontweight="bold")
    ax2.invert_yaxis()

    for bar in bars:
        w = bar.get_width()
        ax2.text(w + 0.8, bar.get_y() + bar.get_height()/2, f"{int(w)}", ha="left", va="center", fontsize=9, fontweight="bold", color="#a94442")

    ax2.set_xlim(0, max(ex_counts) + 10)
    plt.tight_layout()

    out_path = output_dir / "eda_filtering_funnel.png"
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_top_applications(orig_envs, clean_envs, output_dir, top_n=15):
    orig_apps = Counter([env["app"] for env in orig_envs])
    clean_apps = Counter([env["app"] for env in clean_envs])

    top_app_names = [app for app, _ in orig_apps.most_common(top_n)]

    df = pd.DataFrame({
        "App": top_app_names,
        "Before": [orig_apps[app] for app in top_app_names],
        "After": [clean_apps.get(app, 0) for app in top_app_names]
    })

    fig, ax = plt.subplots(figsize=(12, 7))
    x = np.arange(len(top_app_names))
    width = 0.35

    bars1 = ax.bar(x - width/2, df["Before"], width, label="Before Cleaning", color="#4A6FE5", alpha=0.85)
    bars2 = ax.bar(x + width/2, df["After"], width, label="After Cleaning", color="#2EAD6D", alpha=0.9)

    ax.set_ylabel("Number of Environments", fontsize=11, fontweight="bold")
    ax.set_title(f"Top {top_n} Applications Environment Counts (Before vs. After Cleaning)", fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(df["App"], rotation=40, ha="right", fontsize=9.5, fontweight="medium")
    ax.legend(loc="upper right", fontsize=10)

    for bar in bars1:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 0.2, f"{int(h)}", ha="center", va="bottom", fontsize=8)

    for bar in bars2:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 0.2, f"{int(h)}", ha="center", va="bottom", fontsize=8, fontweight="bold", color="#1b6641")

    ax.set_ylim(0, max(df["Before"]) + 3)
    plt.tight_layout()

    out_path = output_dir / "eda_top_applications.png"
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_tags_per_environment(orig_envs, clean_envs, output_dir):
    orig_counts = Counter([len(env.get("tags", [])) for env in orig_envs])
    clean_counts = Counter([len(env.get("tags", [])) for env in clean_envs])

    all_num_tags = sorted(list(set(orig_counts.keys()).union(clean_counts.keys())))

    df = pd.DataFrame({
        "TagsCount": all_num_tags,
        "Before": [orig_counts.get(n, 0) for n in all_num_tags],
        "After": [clean_counts.get(n, 0) for n in all_num_tags]
    })

    fig, ax = plt.subplots(figsize=(9, 6))
    x = np.arange(len(all_num_tags))
    width = 0.35

    bars1 = ax.bar(x - width/2, df["Before"], width, label="Before Cleaning (Avg: {:.2f})".format(np.mean([len(e.get("tags", [])) for e in orig_envs])), color="#4A6FE5", alpha=0.85)
    bars2 = ax.bar(x + width/2, df["After"], width, label="After Cleaning (Avg: {:.2f})".format(np.mean([len(e.get("tags", [])) for e in clean_envs])), color="#2EAD6D", alpha=0.9)

    ax.set_xlabel("Number of Assigned Tags per Environment", fontsize=11, fontweight="bold")
    ax.set_ylabel("Number of Environments", fontsize=11, fontweight="bold")
    ax.set_title("Distribution of Tag Complexity per Environment", fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels([f"{n} Tag" if n == 1 else f"{n} Tags" for n in all_num_tags], fontsize=10)
    ax.legend(loc="upper right", fontsize=10)

    for bar in bars1:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 2, f"{int(h)}", ha="center", va="bottom", fontsize=9)

    for bar in bars2:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 2, f"{int(h)}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#1b6641")

    ax.set_ylim(0, max(max(df["Before"]), max(df["After"])) + 25)
    plt.tight_layout()

    out_path = output_dir / "eda_tags_per_env.png"
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def plot_category_breakdown(orig_envs, clean_envs, output_dir):
    def get_cat_counts(envs):
        vuln_c = 0
        app_c = 0
        other_c = 0
        for env in envs:
            tags = set(env.get("tags", []))
            vuln_c += sum(1 for t in tags if t in VULN_TYPES)
            app_c += sum(1 for t in tags if t in APP_TYPES)
            other_c += sum(1 for t in tags if t not in VULN_TYPES and t not in APP_TYPES)
        return vuln_c, app_c, other_c

    orig_v, orig_a, orig_o = get_cat_counts(orig_envs)
    clean_v, clean_a, clean_o = get_cat_counts(clean_envs)

    categories = ["Vulnerability Types", "Application Types", "Other / Miscellaneous"]
    before_vals = [orig_v, orig_a, orig_o]
    after_vals = [clean_v, clean_a, clean_o]

    fig, ax = plt.subplots(figsize=(9, 6))
    x = np.arange(len(categories))
    width = 0.35

    bars1 = ax.bar(x - width/2, before_vals, width, label="Before Cleaning (Total Tag Occurrences)", color="#4A6FE5", alpha=0.85)
    bars2 = ax.bar(x + width/2, after_vals, width, label="After Cleaning (Total Tag Occurrences)", color="#2EAD6D", alpha=0.9)

    ax.set_ylabel("Tag Occurrences Count", fontsize=11, fontweight="bold")
    ax.set_title("Broad Category Tag Occurrences (Before vs. After Cleaning)", fontsize=13, fontweight="bold", pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=10.5, fontweight="medium")
    ax.legend(loc="upper right", fontsize=10)

    for bar in bars1:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 3, f"{int(h)}", ha="center", va="bottom", fontsize=9)

    for bar in bars2:
        h = bar.get_height()
        if h > 0:
            ax.text(bar.get_x() + bar.get_width()/2, h + 3, f"{int(h)}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#1b6641")

    ax.set_ylim(0, max(before_vals) + 35)
    plt.tight_layout()

    out_path = output_dir / "eda_category_breakdown.png"
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"Saved: {out_path}")


def generate_all_eda_figures(output_dir="eda_output"):
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading environment datasets...")
    orig_envs, clean_envs = load_datasets()

    print(f"Generating EDA Figures in '{out_dir}'...")
    plot_tag_distribution(orig_envs, clean_envs, out_dir)
    plot_filtering_funnel(orig_envs, clean_envs, out_dir)
    plot_top_applications(orig_envs, clean_envs, out_dir)
    plot_tags_per_environment(orig_envs, clean_envs, out_dir)
    plot_category_breakdown(orig_envs, clean_envs, out_dir)

    print("\nAll EDA figures successfully created and saved!")


if __name__ == "__main__":
    generate_all_eda_figures()
