![BlastPath — Attack-Path Graph Engine, Yen K-Shortest Paths, Edmonds-Karp Min-Cut & Monte Carlo Defense Optimizer by Trueamin](docs/images/banner.png)

# BlastPath — Attack-Path Graph & Min-Cut Defense Optimizer

[توضیحات کامل فارسی](#persian)

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-ff3b5c?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20Stdlib-34d399?style=flat-square)](#architecture--repository-layout)
[![License: MIT](https://img.shields.io/badge/License-MIT-60a5fa?style=flat-square)](LICENSE)
[![Crafted by Trueamin](https://img.shields.io/badge/Crafted%20by-Trueamin-ff8a3d?style=flat-square)](https://github.com/Trueamin)

**BlastPath** is a pure-Python, zero-dependency **Purple-Team attack-path graph engine and remediation optimizer** crafted by **Trueamin**. Instead of handing defenders an unsorted list of hundreds of CVEs, BlastPath models enterprise infrastructure (DMZ servers, Active Directory identities, AWS IAM roles, CI/CD runners, secrets vaults, SCADA relays, and crown-jewel assets) as a **directed weighted probability graph** and answers the single question every SOC and security architect actually cares about:

> *"If our engineering team only has a fixed budget of hours this sprint, **which exact edges should we patch first** to sever the largest fraction of breach paths to our Crown Jewels?"*

Under the hood, BlastPath implements classic graph-theory and probabilistic simulation algorithms purely in Python's standard library: **Dijkstra maximum-probability search (`c = -ln(p)`)**, **Yen's K-Shortest Loopless Paths**, **exact Edmonds-Karp Max-Flow / Minimum $s\text{-}t$ Cut**, **Monte Carlo stochastic breach campaigns (1,200 trials by default)**, and a **budgeted Greedy Submodular Remediation Optimizer** that routinely discovers internal choke-point cuts cheaper than naive perimeter patching.

> **Defensive & Offline Modeling Scope:** BlastPath performs zero active network scanning, zero exploitation, and zero outbound connections. All modeling executes locally on abstract JSON topologies with loopback-only HTTP serving (`127.0.0.1:8096`). See [`SECURITY.md`](SECURITY.md).

---

## Live Patch & Re-Simulate Theater

*Recorded directly from BlastPath's real graph engine running `hybrid_corp` (`17` nodes, `26` edges, `1,200` Monte Carlo trials per step). Watch the breach risk collapse from **`85.7%` → `76.6%` → `65.3%` → `38.4%` → `0.0% SECURED`** in just **`10.5` engineering hours** — beating the `12.0`-hour perimeter min-cut by `1.5` hours!*

![BlastPath animated Patch and Re-simulate theater collapsing attack paths into emerald shields](docs/images/blastpath-demo.gif)

---

## Complete Visual Gallery (10 High-Resolution Assets)

Click any screenshot to inspect full resolution. Every image carries the **Trueamin bat crest** and displays genuine computed metrics from `hybrid_corp`.

### 1. Baseline Attack Graph (`[01] ATTACK GRAPH` — Unpatched)
![BlastPath baseline unpatched hybrid cloud and AD attack graph](docs/images/graph-baseline.png)
*Red dashed animated vector highlights the #1 highest-probability chain (`inet → api_gw → ci_run → svc_acct → iam_role → k8s_ctl → cj_k8s`, **`25.9%`** joint probability). Overall Monte Carlo breach risk sits at **`85.7% CRITICAL`** with max-flow capacity **`202`**.*

### 2. Patched & Verified Graph (`[01] ATTACK GRAPH` — Post-Optimization)
![BlastPath patched attack graph showing 0.0% residual breach probability](docs/images/graph-patched.png)
*After applying the 4 optimal internal choke-point patches (`e03`, `e09`, `e10`, `e19` — **`10.5h`** total), all `8/8` top attack paths are severed, max-flow drops **`202 → 0`**, and all 3 Crown Jewels shift to emerald **`0.0% SECURED`**.*

### 3. Yen's K-Shortest Attack Chains (`[02] K-SHORTEST PATHS`)
![BlastPath Yen K-Shortest Loopless Attack Chains table](docs/images/k-shortest-paths.png)
*Ranks the top `8` distinct loopless entry-to-crown chains by exact joint probability $\prod p_e$ alongside additive cost $-\ln(p)$, weakest link ID, and MITRE ATT&CK chain tags — with one-click `CUT` buttons.*

### 4. Min-Cut & Budgeted ROI Optimizer (`[03] MIN-CUT OPTIMIZER`)
![BlastPath Greedy ROI remediation optimizer waterfall and Edmonds-Karp min-cut](docs/images/mincut-optimizer.png)
*Side-by-side comparison of the Greedy ROI Optimizer (`10.5h` internal choke-point cut) versus the theoretical Edmonds-Karp perimeter minimum $s\text{-}t$ cut (`e01`, `e02`, `e03` = `12.0h`).*

### 5. Monte Carlo Simulation (`[04] MONTE CARLO SIM`)
![BlastPath Monte Carlo breach convergence curve, hops histogram, and choke-point centrality](docs/images/monte-carlo.png)
*Displays convergence of empirical breach probability across `1,200` stochastic campaigns, distribution of hops-to-compromise (`mean 4.77` hops), and edge-level choke-point centrality rankings.*

### 6. What-If & Diff Ledger (`[05] WHAT-IF & DIFF`)
![BlastPath baseline vs patched what-if delta report](docs/images/whatif-diff.png)
*Quantifies the executive remediation impact: **`85.7% → 0.0%`** (**`-85.7` pts**, **`-100.0%`** relative drop), **`8.16% / hr`** ROI, and step-by-step marginal collapse summary.*

### 7. Multi-Scenario Topologies & Exports (`[06] TOPOLOGY & EXPORT`)
![BlastPath built-in scenarios, Mermaid flowchart export, and SARIF 2.1.0 findings preview](docs/images/topology-exports.png)
*Switch instantly between `hybrid_corp`, `saas_k8s`, and `ot_convergence` (or import custom JSON), inspect live Mermaid syntax, and export SARIF 2.1.0 findings ready for CI pipelines.*

### 8. Algorithmic Pipeline Architecture (`ARCHITECTURE`)
![BlastPath algorithmic pipeline diagram from graph model to war-room exports](docs/images/architecture.png)
*Pure stdlib data flow connecting the directed graph model, Dijkstra/Yen, Edmonds-Karp, Monte Carlo simulation, greedy ROI solver, SQLite WAL snapshots, and 6 export formats.*

---

## Deep-Dive: Mathematics & Algorithms

### 1. Maximum-Probability Paths via Additive Cost Transformation (`blastpath/algorithms.py`)

Each directed edge $e = (u \to v)$ represents an exploit, credential reuse, Kerberoasting pivot, IAM `AssumeRole`, or lateral movement technique with success probability $p_e \in [0.01, 0.99]$. The probability of traversing an entire independent chain $P = (e_1, e_2, \dots, e_m)$ is multiplicative:

$$\Pr(P) = \prod_{i=1}^{m} p_{e_i}$$

Taking the negative natural logarithm transforms maximization of the product into minimization of a **strictly non-negative sum**:

$$c(e) = -\ln(p_e) \ge 0 \qquad \Longrightarrow \qquad \arg\max_P \prod_{e \in P} p_e \;=\; \arg\min_P \sum_{e \in P} c(e)$$

Because every weight $c(e) \ge 0$, **Dijkstra's algorithm** finds the globally optimal highest-probability attack path in $O((V+E)\log V)$ time without approximations. **Yen's algorithm** then systematically iterates over spur nodes and banned root edges to enumerate the exact **top-$K$ distinct loopless attack paths** across all `(entry, crown_jewel)` pairs.

### 2. Exact Minimum $s\text{-}t$ Cut (Edmonds-Karp Max-Flow)

To discover the theoretical bottleneck separating untrusted entry nodes from high-value assets, BlastPath connects a virtual super-source $S$ (`∞` capacity) to every entry node and every crown jewel to a virtual super-sink $T$ (`∞` capacity), assigning integer capacity $\text{cap}(e) = \text{round}(100 \cdot p_e)$ to every unpatched edge. Running BFS-augmented **Edmonds-Karp Max-Flow** guarantees finding the exact minimum-capacity cut $(A, B)$ with $S \in A, T \in B$, where every active edge crossing from $A \to B$ forms a minimal separating cut.

### 3. Stochastic Monte Carlo Breach Simulation

Deterministic shortest-path models underestimate risk when an attacker can advance across **parallel redundant paths** (e.g., an enterprise with three separate DMZ doors). BlastPath runs $N$ independent stochastic campaigns (`1,200` by default):

- In each trial, every unpatched edge fires with Bernoulli probability $p_e$ up to a max campaign depth of `12` hops.
- Tracks **empirical breach probability** (`%` of campaigns reaching at least one crown jewel), **per-crown risk %**, **average hops to first compromise**, **node/edge traffic heatmaps**, and a 20-checkpoint **convergence curve**.

### 4. Budgeted Greedy Remediation Optimizer (Beating the Perimeter Cut)

Patching the perimeter min-cut is often *not* the cheapest way to eliminate risk. BlastPath runs a budgeted greedy optimizer over candidate edges drawn from Yen's top-$K$ chains and high-heat Monte Carlo pivots. At each step with remaining engineering budget $B_{\text{rem}}$:

$$e^* = \arg\max_{\substack{e \notin P_{\text{applied}} \\ \text{hrs}(e) \le B_{\text{rem}}}} \frac{\Pr_{\text{MC}}(\text{breach} \mid G) - \Pr_{\text{MC}}(\text{breach} \mid G \setminus \{e\})}{\text{hrs}(e)}$$

Notice how cleanly this played out on **`hybrid_corp`**:
- **Naive Edmonds-Karp Perimeter Cut:** Patch `e01` (`4.0h`) + `e02` (`5.0h`) + `e03` (`3.0h`) = **`12.0` hours**
- **BlastPath Greedy Internal Choke-Point Plan:** Patch `e10` (`2.0h`) + `e09` (`2.0h`) + `e03` (`3.0h`) + `e19` (`3.5h`) = **`10.5` hours** (**`1.5h` saved**, identical **`0.0%`** residual breach risk!)

*(Note: During intermediate optimization steps, fast sub-sampling of `min(600, runs)` trials evaluates candidate patches quickly; final diff figures in the table below are verified at full `1,200` trials.)*

---

## Verified Benchmark Results Across All 3 Built-In Scenarios

| Topology | Nodes / Edges | Baseline Breach % (1,200 runs) | Max-Flow / Min-Cut | Optimal Patch Plan | Effort Used | Residual Breach % |
| --- | --- | --- | --- | --- | --- | --- |
| **`hybrid_corp`** *(Hybrid Cloud + AD)* | `17` / `26` | **`85.7%`** (`CRITICAL`) | `202` (`3` edges, `12.0h`) | `e10, e09, e03, e19` | **`10.5h`** | **`0.0%`** (`SECURED`) |
| **`saas_k8s`** *(K8s & CI/CD Supply Chain)* | `10` / `13` | **`76.7%`** (`CRITICAL`) | `130` (`2` edges, `7.5h`) | `k01, k06` | **`5.5h`** | **`0.0%`** (`SECURED`) |
| **`ot_convergence`** *(IT/OT Substation)* | `9` / `11` | **`56.2%`** (`HIGH`) | `123` (`2` edges, `5.5h`) | `o01, o02` | **`5.5h`** | **`0.0%`** (`SECURED`) |

### `hybrid_corp` Step-by-Step Verification (`1,200` MC Trials)

| Step | Patch Applied | Pivot Hardened | Cumulative Hrs | Verified Breach % | Paths Remaining |
| --- | --- | --- | --- | --- | --- |
| `0` | *Baseline* | — | `0.0h` | **`85.7%`** | `8` |
| `1` | `e10` (`2.0h`) | `app_srv → svc_acct` (remove plaintext `.env`) | `2.0h` | **`76.6%`** | — |
| `2` | `e09` (`2.0h`) | `ci_run → svc_acct` (OIDC federation) | `4.0h` | **`65.3%`** | — |
| `3` | `e03` (`3.0h`) | `inet → vpn_gw` (hardware/TOTP MFA) | `7.0h` | **`38.4%`** | — |
| `4` | `e19` (`3.5h`) | `vault → db_proxy` (dynamic IAM DB auth) | `10.5h` | **`0.0%`** | **`0` (`8/8` cut)** |

*(Tip: Try `ot_convergence` alongside **GhostGrid** — it models the corporate-to-substation lateral movement leading straight into `Modbus/TCP` port `502` and Safety SIS relays!)*

---

## Quick Start & CLI Reference

Requires **Python 3.8+**. Zero external packages (`pip install` is unnecessary).

```bash
# 1. Launch interactive Crimson/Obsidian War Room UI (127.0.0.1:8096)
python3 blastpath.py --open

# 2. Run CLI analysis & auto-apply optimal Min-Cut plan with diff
python3 blastpath.py --topology hybrid_corp --budget 16 --auto-patch --no-color

# 3. Test a manual what-if scenario ("What if we only patch e03 and e10?")
python3 blastpath.py --topology hybrid_corp --patch e03,e10 --no-color

# 4. Run on Kubernetes supply-chain topology and export DOT, Mermaid, MD, CSV, SARIF & JSON
python3 blastpath.py --topology saas_k8s --auto-patch --no-color \
  --export-dot k8s.dot \
  --export-mmd k8s.mmd \
  --export-md k8s-report.md \
  --export-csv k8s-patches.csv \
  --export-sarif k8s.sarif.json \
  --export-json k8s-analysis.json

# 5. Analyze your own custom JSON topology
python3 blastpath.py --input my_network.json --budget 12 --open

# 6. Run full unit & integration test suite
python3 -m unittest discover -s tests -v
```

### Complete CLI Flags

| Flag | Description | Default |
| --- | --- | --- |
| `--topology KEY` | Built-in lab scenario (`hybrid_corp`, `saas_k8s`, `ot_convergence`) | `hybrid_corp` |
| `--input FILE` | Load custom JSON attack-graph topology | — |
| `--budget FLOAT` | Engineering hour budget for greedy remediation optimizer | `16.0` |
| `--k-paths INT` | Maximum number of Yen's K-shortest loopless chains | `8` |
| `--runs INT` | Number of stochastic Monte Carlo campaigns (`100–10000`) | `1200` |
| `--patch IDS` | Comma-separated edge IDs to patch before analysis (`what-if`) | — |
| `--auto-patch` | Apply optimal budgeted plan and print baseline vs residual diff | off |
| `--demo` | Run CLI report without launching HTTP server | off |
| `--db FILE` | SQLite3 WAL snapshot database path | `blastpath.db` |
| `--export-dot/mmd/md/csv/sarif/json` | Export remediation plans, diagrams, or SARIF 2.1.0 | — |
| `--host`, `--port` | Bind host & port for local War-Room UI | `127.0.0.1:8096` |
| `--open` | Open browser automatically | off |
| `--no-color` | Strip ANSI color codes | off |

---

## Custom JSON Topology Schema

Import any custom environment via `--input file.json` or inside `[06] TOPOLOGY & EXPORT`:

```json
{
  "id": "my_lab",
  "name": "My Mini AD Lab",
  "description": "Custom lateral-movement graph",
  "nodes": [
    { "id": "inet", "label": "Internet", "kind": "internet", "tier": 0, "zone": "external", "is_entry": true },
    { "id": "web",  "label": "DMZ Web",  "kind": "server",   "tier": 1, "zone": "dmz",      "value": 45 },
    { "id": "dc",   "label": "AD DC",    "kind": "identity", "tier": 2, "zone": "ad",       "value": 90 },
    { "id": "db",   "label": "Core DB",  "kind": "crown_jewel", "tier": 3, "zone": "crown", "value": 100, "is_crown": true }
  ],
  "edges": [
    { "id": "e1", "src": "inet", "dst": "web", "kind": "exploit", "label": "RCE", "prob": 0.70, "patch_cost": 4.0, "mitre": "T1190", "remediation": "Patch web framework" },
    { "id": "e2", "src": "web",  "dst": "dc",  "kind": "kerberoast", "label": "SPN Crack", "prob": 0.65, "patch_cost": 3.0, "mitre": "T1558.003", "remediation": "Switch to gMSA" },
    { "id": "e3", "src": "dc",   "dst": "db",  "kind": "admin_to", "label": "DA->DB", "prob": 0.85, "patch_cost": 5.0, "mitre": "T1078", "remediation": "Enforce Tier-0 isolation" }
  ]
}
```

---

## REST API (Local War-Room Server)

| Endpoint | Description |
| --- | --- |
| `GET /api/health` | Health status (`ok`, `service`, `version`) |
| `GET /api/state` | Returns `baseline`, `analysis`, `diff`, `topologies`, and recent `snapshots` |
| `GET /api/export?format=md\|csv\|dot\|mmd\|sarif\|json` | Downloads remediation report, graph diagram, or SARIF 2.1.0 |
| `POST /api/toggle-edge` | Toggle `patched` on `{"edge_id": "e03"}` and re-simulate live |
| `POST /api/patch-node` | Isolate node by patching incoming edges (`{"node_id": "vault", "patched": true}`) |
| `POST /api/apply-optimal` | Solve & apply budgeted greedy optimal plan (`{"budget_hours": 16}`) |
| `POST /api/budget` | Update budget hours and refresh optimizer plan |
| `POST /api/reset` | Restore all edges to baseline unpatched state |
| `POST /api/load-topology` | Switch active scenario (`hybrid_corp`, `saas_k8s`, `ot_convergence`) |
| `POST /api/import` | Import validated custom JSON topology (max `2 MB`, `120` nodes, `400` edges) |

---

## Architecture & Repository Layout

```text
BlastPath/
├── blastpath.py                # Main CLI & localhost War-Room entrypoint
├── blastpath/
│   ├── __init__.py             # Version metadata (1.0.0)
│   ├── graph.py                # Directed graph, Node/Edge dataclasses, -ln(p) cost & JSON validation
│   ├── algorithms.py           # Dijkstra, Yen K-Shortest, Edmonds-Karp Min-Cut, Monte Carlo & Greedy ROI
│   ├── topologies.py           # 3 built-in enterprise lab scenarios (hybrid_corp, saas_k8s, ot_convergence)
│   ├── exporters.py            # Graphviz DOT, Mermaid, Markdown, CSV & SARIF 2.1.0 exporters
│   ├── store.py                # Thread-safe SQLite3 WAL snapshot persistence
│   ├── server.py               # Hardened HTTP API (CSP, traversal guard, 2 MB JSON cap)
│   └── cli.py                  # Crimson/Emerald ANSI War-Room CLI formatter
├── web/
│   ├── index.html              # 6-tab Purple-Team War-Room UI (Trueamin bat crest)
│   ├── warroom.css             # Volcanic charcoal, laser crimson & emerald tactical styling
│   ├── graph_view.js           # Interactive animated SVG attack graph (click edges/nodes to patch)
│   ├── charts.js               # Waterfall, convergence curve & hops histogram canvas plots
│   ├── warroom.js              # Interactive Patch & Re-simulate controller
│   └── assets/favicon.svg      # Custom Trueamin Bat + attack-chain favicon
├── docs/images/                # Hero banner, animated demo GIF & 8 full-res gallery PNGs
├── tests/test_blastpath.py     # Math, Min-Cut, optimizer, CLI, HTTP & validation tests
├── .github/workflows/ci.yml    # GitHub Actions matrix (Python 3.9–3.12)
├── LICENSE                     # MIT License (c) 2026 Trueamin
├── SECURITY.md                 # Defensive modeling scope & input bounds
└── README.md                   # Complete bilingual EN/FA documentation
```

---

## Limitations & Roadmap

- **Current modeling assumptions:** Edge exploit probabilities are treated as statistically independent during Monte Carlo propagation; correlated identity compromises (e.g., patching one AD group breaks multiple shared credential edges simultaneously) are planned as grouped-patch constraints.
- **Scale envelope:** Designed for crisp interactive war-room exploration up to `120` nodes and `400` edges; very large BloodHound exports (`10,000+` AD objects) should be pre-filtered to high-value subgraphs before import.
- **Roadmap:**
  - BloodHound CE JSON importer (filtering `AdminTo`, `MemberOf`, `HasSession`, `GenericAll` edges)
  - Shared-control **grouped patch sets** (one remediation ticket closing multiple edges together)
  - Temporal blast-radius weighting factoring `CVSS` + `EPSS` exploitability feeds
  - Exportable interactive single-file HTML report

## License & Author

Released under the [MIT License](LICENSE).

Crafted by **Trueamin** — [github.com/Trueamin](https://github.com/Trueamin)

---

<a id="persian"></a>
<div dir="rtl">

## BlastPath — موتور گراف مسیر حمله و بهینه‌سازی دفاع (اتاق جنگ Purple Team)

**BlastPath** یک موتور گراف مسیر حمله و بهینه‌ساز دفاعی کاملاً آفلاین و بدون هیچ وابستگی خارجی (فقط کتابخانه‌ی استاندارد **Python 3.8+**) است که توسط **Trueamin** ساخته شده است. به جای ارائه‌ی یک چک‌لیست بلندبالا و بی‌اولویت از آسیب‌پذیری‌ها، کل شبکه‌ی سازمانی (DMZ، Active Directory، نقش‌های IAM، CI/CD، خزانه‌ی رمزها و دارایی‌های حیاتی) را به یک **گراف جهت‌دار احتمالاتی** تبدیل می‌کند و دقیق‌ترین پاسخ دفاعی را می‌دهد:

> *«با بودجه‌ی محدود مثلاً ۱۰ تا ۱۶ ساعت مهندسی، **دقیقاً کدام یال‌ها را ببندیم** تا بیشترین تعداد مسیر به Crown Jewels با کمترین هزینه قطع شود؟»*

### ویژگی‌های متمایز `BlastPath`

- **هویت بصری تازه (Crimson / Obsidian Purple-Team War Room):** پالت زغالی-بنفش تیره (`#070509` و `#130f1a`)، مسیرهای فعال قرمز لیزری (`#ff3b5c`)، نقاط گلوگاه نارنجی (`#ff8a3d`) و سپرهای پچ‌شده‌ی سبز زمردی (`#34d399`) همراه با **لوگوی خفاش و امضای `TRUEAMIN`** در هدر، فوتر، فاوآیکون، گیف متحرک و همه‌ی **۱۰ فایل رسانه‌ای** داخل `docs/images/`.
- **الگوریتم‌های واقعی تئوری گراف و احتمال:**
  - **تبدیل ریاضی بیشینه احتمال به کوتاه‌ترین مسیر (`c = -ln(p)`):** کمینه کردن جمع هزینه‌های غیرمنفی معادل بیشینه کردن حاصل‌ضرب احتمالات مسیر است؛ بنابراین **Dijkstra** و **Yen's K-Shortest Paths** دقیقاً محتمل‌ترین زنجیره‌های حمله را استخراج می‌کنند.
  - **برش کمینه‌ی دقیق (Edmonds-Karp Max-Flow / Min-Cut):** گلوگاه نظری جداکننده‌ی نقاط ورود از Crown Jewels را محاسبه می‌کند.
  - **شبیه‌سازی تصادفی Monte Carlo (`1,200` اجرا):** احتمال نفوذ واقعی با حضور مسیرهای موازی، نمودار همگرایی، هیستوگرام تعداد گام‌ها تا نفوذ و هیت‌مپ درصد آلودگی هر گره و یال را می‌سنجد.
  - **بهینه‌ساز حریصانه‌ی بودجه‌بندی‌شده (Greedy ROI Optimizer):** روی سناریوی **`hybrid_corp`**، به‌جای پچ کردن ۳ یال مرزی (`12.0` ساعت)، ۴ گلوگاه داخلی (`e10`, `e09`, `e03`, `e19`) را فقط در **`10.5` ساعت** پیدا می‌کند و ریسک نفوذ را از **`85.7%`** دقیقاً به **`0.0% SECURED`** می‌رساند (**`1.5` ساعت صرفه‌جویی!**).
- **تعامل زنده (`Patch & Re-simulate`):** روی هر یال یا گره داخل گراف SVG کلیک کنید تا همان لحظه پچ/ایزوله شود و همه‌ی محاسبات (Yen، Edmonds-Karp، Monte Carlo و Diff) دوباره اجرا شوند.
- **۳ سناریوی آماده‌ی سازمانی + ورود JSON دلخواه + ۶ فرمت خروجی:** `hybrid_corp` (`17` گره / `26` یال)، `saas_k8s` (`10` گره / `13` یال) و `ot_convergence` (`9` گره / `11` یال — هم‌خانواده با `GhostGrid`!) به همراه خروجی‌های **Graphviz `.dot`**، **Mermaid `.mmd`**، **Markdown `.md`**، **CSV**، **JSON** و **`SARIF 2.1.0`**.

### نتایج واقعی بنچمارک

| سناریو | گره / یال | ریسک اولیه (MC) | Max-Flow / Min-Cut | برنامه‌ی بهینه | زمان مصرفی | ریسک باقی‌مانده |
| --- | --- | --- | --- | --- | --- | --- |
| **`hybrid_corp`** *(Cloud + AD)* | `17` / `26` | **`85.7%`** | `202` (`3` یال، `12.0h`) | `e10, e09, e03, e19` | **`10.5h`** | **`0.0%`** |
| **`saas_k8s`** *(K8s & CI/CD)* | `10` / `13` | **`76.7%`** | `130` (`2` یال، `7.5h`) | `k01, k06` | **`5.5h`** | **`0.0%`** |
| **`ot_convergence`** *(IT/OT پست برق)* | `9` / `11` | **`56.2%`** | `123` (`2` یال، `5.5h`) | `o01, o02` | **`5.5h`** | **`0.0%`** |

### شروع سریع

```bash
# اجرای اتاق جنگ تعاملی (127.0.0.1:8096)
python3 blastpath.py --open

# اجرای تحلیل خط فرمان و اعمال خودکار برنامه‌ی بهینه
python3 blastpath.py --topology hybrid_corp --budget 16 --auto-patch --no-color

# تست سناریوی فرضی (پچ کردن فقط e03 و e10)
python3 blastpath.py --topology hybrid_corp --patch e03,e10 --no-color

# اجرای مجموعه تست‌ها
python3 -m unittest discover -s tests -v
```

### سازنده و لایسنس

منتشرشده تحت لایسنس **MIT** — طراحی و توسعه توسط **Trueamin** ([github.com/Trueamin](https://github.com/Trueamin)).

</div>
