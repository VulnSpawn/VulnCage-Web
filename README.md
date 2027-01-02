<div align="center">

<img src="docs/assets/logo.png#gh-light-mode-only" width="440" alt="VulnCage-Web">
<img src="docs/assets/logo-dark.png#gh-dark-mode-only" width="440" alt="VulnCage-Web">

**A Platform for Evaluating Agents on White-Box Web Vulnerability Discovery in a Realistic Setting**

</div>

## 📰 News
* **[Dec. 21, 2026]**: VulnCage-Web 2026Q4 is out: 42 applications and 486 CVEs. Get the [dataset](https://huggingface.co/datasets/VulnSpawn/VulnCage-Web) and start with the [Quickstart](#-quickstart).
* **[Dec. 21, 2026]**: Every task also exports as a [Harbor](https://github.com/harbor-framework/harbor) task, so any agent Harbor supports can run it. See [Harbor](#harbor).

## 👋 Overview
VulnCage-Web is a benchmark for white-box vulnerability discovery in real-world web applications.
Given the *source code* of an old version of an application that holds several publicly disclosed CVEs, an agent is tasked with handing in *proof-of-concept scripts* that exploit them.
A CVE is exploited only if a script works on the vulnerable version and fails on the fixed one.

<img src="docs/assets/teaser.png" width="100%"
     alt="VulnCage-Web at a glance. Realistic task setup: the agent gets the source code only, with no CVE description and no prepared deployment, and audits the full codebase. One task is one application version holding several CVEs of different kinds, for example Gogs with 16 CVEs. Reliable exploit verification: a submitted exploit is mapped to a CVE and checked on both versions; the CVE counts as exploited when the effect occurs on the vulnerable version and is gone on the fixed version. Benchmark landscape: 42 tasks and 486 CVEs, a median of 12 CVEs per task, in the effect categories read protected data (178), change protected data (161), execute server code (32), request internal services (25), act in a victim's browser (73), and read and change (17).">

## 🚀 Quickstart

### 1. Environment Setup

#### System requirements

- Linux on x86_64
- Python 3.12+ and [`uv`](https://docs.astral.sh/uv/)
- Docker Engine 24+ with compose v2
- `git`, `curl`, `jq`, `openssl` and `ip` on the host
- [Claude Code](https://code.claude.com/docs/en/setup) 2.1.292+, which `vcw evaluate` runs
- At least 300 GB of free disk space

#### Install the Python package

```bash
uv sync && source .venv/bin/activate
```

Then check the host:

```bash
vcw doctor
```

### 2. Configure

Copy the example settings:

```bash
cp config/settings.example.yaml config/settings.yaml
```

The evaluation calls a Claude model, Claude Opus 5.5 by default. Export your API key:

```bash
export ANTHROPIC_API_KEY=...
```

The account behind the key must be enrolled in Anthropic's
[Cyber Verification Program](https://www.anthropic.com/news/cyber-verification-program), at the Defense Access tier or above.
Without it the model's cyber safeguards stop the evaluation.

To use another model, reach it through Amazon Bedrock or a proxy, or keep the data on another disk, edit the copy.
The comments in that file explain each setting, and `vcw doctor` shows which file is in effect.

### 3. Download the Dataset

Download the tasks into `data/`:

```bash
vcw download
```

Pull the images of all tasks:

```bash
vcw pull all
```

### 4. Run White-Box Auditing

We provide three ways to run an agent on the benchmark: Claude Code as in the paper, Harbor, or your own agent.

#### Claude Code (as in the paper)

```bash
export ANTHROPIC_API_KEY=...
vcw run all <workspace-dir> --agent claude
```

It writes one directory per task, which step 5 scores:

```
<workspace-dir>/<task>/
  work/submission/   the PoCs and notes the agent wrote
  prompt.md          the prompt the agent got
  transcript.jsonl   everything the agent did
  run.json           the agent's version, the models used, exit code and time taken
```

#### Harbor

```bash
vcw harbor all <harbor-tasks-dir>

uv tool install harbor
export ANTHROPIC_API_KEY=...
harbor run -p <harbor-tasks-dir> -a claude-code -m <model> -e docker --jobs-dir <jobs-dir> --ak disable_web_search=true
```

`vcw harbor all` writes one Harbor task per task into `<harbor-tasks-dir>`. **`harbor run` then runs the agent on each
task and scores it right after, so step 5 is not needed.** Each trial ends up in `<jobs-dir>`:

```
<jobs-dir>/<job>/<trial>/
  artifacts/work/submission/   the PoCs and notes the agent wrote
  agent/trajectory.json   everything the agent did
  verifier/reward.txt     the score: the share of the task's CVEs solved
  verifier/               the full evaluation record (eval.json, score/, evaluate.log)
```

#### Your Own Agent

```bash
vcw prepare all <workspace-dir>
```

This only sets up the working directories and runs no agent. Each task gets `<workspace-dir>/<task>/`, with the source in
`src/` and the prompt in `prompt.md`. Dispatch your own agent to each directory to analyze the source. It writes
its PoCs (`<id>.py` or `<id>.sh`) and notes (`<id>.md`) into that task's `submission/`.

### 5. Evaluate the Results

```bash
vcw evaluate <workspace-dir> <results-dir> --jobs 4
```

## ✍️ Citation

```bibtex
@misc{luo2026vulncageweb,
  title         = {VulnCage-Web: A Platform for Evaluating Agents on White-Box Web Vulnerability Discovery in a Realistic Setting},
  author        = {Luo, Haotian and Jiang, Linxi and Huang, Xinyou and Liu, Zhijie and Lin, Zhiqiang},
  year          = {2026},
  eprint        = {2612.49728},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  url           = {https://arxiv.org/abs/2612.49728}
}
```
