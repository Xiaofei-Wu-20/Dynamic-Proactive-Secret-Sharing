#!/usr/bin/env python3
"""
evaluation/plot_op_cost_comparison.py

GKM22 vs Ours: weighted cryptographic operation cost comparison (Figure 4).

Groups 10 cryptographic operations into 4 categories shown as stacked bars:
  - Pairing-based verification: KZG.VerifyEval + KZG.VerifyDeg + BLS.Verify + BLS.VerifyAgg
  - Commitment & Evaluation:    KZG.Commit + KZG.ProveDeg + KZG.Eval
  - Signing:                    BLS.Sign
  - Lagrange interpolation:     Lagrange.Interp + Lagrange.EvalZero

Each operation count is multiplied by its measured latency (from micro-benchmarks)
to obtain a weighted computational cost estimate.
Y-axis: "Estimated computational cost (s)" — an analytical lower bound
based on micro-benchmark measurements.

Layout: 1x3 subplots (Share / Handoff / Reconstruct).
Each n group has 4 bars:
  [GKM22-Opt, Ours-Opt | gap | GKM22-Worst, Ours-Worst]
GKM22 bars use hatch fill; Ours bars use solid fill.

X-axis matches Experiment 1: n in {7,15,23,31,39,47,55,63}, t=(n-1)/2.

Usage:
    cd evaluation
    python3 plot_op_cost_comparison.py
"""

import os, sys, csv
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import matplotlib.patches as mpatches

# ----------------------------------------------------------------
# Academic-paper style
# ----------------------------------------------------------------
plt.rcParams.update({
    'font.size': 11,
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'CMU Serif', 'DejaVu Serif', 'serif'],
    'mathtext.fontset': 'cm',
    'axes.labelsize': 13,
    'axes.titlesize': 14,
    'axes.labelpad': 6,
    'axes.linewidth': 0.8,
    'axes.edgecolor': '#4a4a4a',
    'axes.labelcolor': '#1a1a1a',
    'xtick.labelsize': 11,
    'ytick.labelsize': 11,
    'xtick.direction': 'in',
    'ytick.direction': 'in',
    'xtick.major.width': 0.8,
    'ytick.major.width': 0.8,
    'xtick.major.size': 4,
    'ytick.major.size': 4,
    'xtick.major.pad': 4,
    'ytick.major.pad': 4,
    'xtick.color': '#333333',
    'ytick.color': '#333333',
    'legend.fontsize': 12,
    'legend.frameon': True,
    'legend.framealpha': 0.92,
    'legend.edgecolor': '#cccccc',
    'legend.fancybox': False,
    'legend.borderpad': 0.4,
    'legend.handlelength': 1.4,
    'axes.grid': True,
    'grid.alpha': 0.3,
    'grid.linestyle': '-',
    'grid.linewidth': 0.5,
    'grid.color': '#b0b0b0',
    'lines.linewidth': 1.8,
    'lines.markersize': 6,
    'lines.markeredgewidth': 0.8,
    'lines.markeredgecolor': 'white',
    'figure.dpi': 150,
    'figure.facecolor': 'white',
    'savefig.dpi': 600,
    'savefig.bbox': 'tight',
    'savefig.pad_inches': 0.05,
    'savefig.facecolor': 'white',
    'savefig.transparent': False,
})

FIGURES_DIR = 'figures'


def ensure_dirs():
    os.makedirs(FIGURES_DIR, exist_ok=True)


def save_fig(fig, basename):
    path = os.path.join(FIGURES_DIR, basename + '.pdf')
    fig.savefig(path)
    print('  -> Saved ' + path)


# ================================================================
# Micro-benchmark latencies (us) — loaded dynamically from micro.csv
# ================================================================
def _load_micro_csv(path='results/micro.csv'):
    """Load micro.csv and build MICRO dict.

    CSV format:  operation, parameter, median_us
    Parameter conventions:
      - '-'      → constant (no t-dependence)
      - 't=3'    → KZG ops measured at specific t values
      - 'k=4'    → BLS_VerifyAgg measured at specific signer counts
      - 'n=4'    → Lagrange ops measured at specific point counts (= t+1)

    Returns dict: op_name → lambda(t) → median_us
    For t-dependent ops, uses exact lookup from measured data.
    For constant ops, returns the same value regardless of t.
    """
    raw = {}  # op_name -> {param_key: median_us}
    with open(path, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            op = row['operation'].strip()
            param = row['parameter'].strip()
            val = float(row['median_us'])
            if op not in raw:
                raw[op] = {}
            raw[op][param] = val

    micro = {}

    # KZG ops that scale with t: exact lookup by t value
    for op in ['KZG_Commit', 'KZG_ProveDeg', 'KZG_Eval']:
        # Build {t_int: value} lookup table
        table = {}
        for key, val in raw[op].items():
            if key.startswith('t='):
                table[int(key[2:])] = val
        micro[op] = (lambda tbl: lambda t: tbl[t])(table)

    # KZG verification ops: constant (independent of t)
    for op in ['KZG_VerifyEval', 'KZG_VerifyDeg']:
        micro[op] = (lambda v: lambda t: v)(raw[op]['-'])

    # BLS ops: constant (no t-dependence)
    micro['BLS_Sign'] = (lambda v: lambda t: v)(raw['BLS_Sign']['-'])
    micro['BLS_Verify'] = (lambda v: lambda t: v)(raw['BLS_Verify']['-'])

    # BLS_VerifyAgg: nearly constant regardless of signer count.
    # Use the average of measured values as a constant approximation,
    # since the dominant cost is a single pairing check and the
    # public-key aggregation (G2 point additions) is negligible.
    if 'BLS_VerifyAgg' in raw:
        agg_vals = list(raw['BLS_VerifyAgg'].values())
        avg_agg = sum(agg_vals) / len(agg_vals)
        micro['BLS_VerifyAgg'] = (lambda v: lambda t: v)(avg_agg)
    else:
        # Fallback: approximate as BLS_Verify (single pairing check)
        micro['BLS_VerifyAgg'] = micro['BLS_Verify']

    # Lagrange ops: exact lookup by point count (= t+1)
    for op in ['LagrangeInterp', 'LagrangeEvalZero']:
        table = {}
        for key, val in raw[op].items():
            if key.startswith('n='):
                table[int(key[2:])] = val
        # Caller passes t; Lagrange uses t+1 points
        micro[op] = (lambda tbl: lambda t: tbl[t + 1])(table)

    return micro


MICRO = _load_micro_csv()


# ================================================================
# Operation count formulas (per party per secret)
# ================================================================

# --- Ours: Share ---
# Dealer verifies n individual ACKs (BLS_Verify),
# Verifier checks 1 aggregated signature (BLS_VerifyAgg).
def ours_share_opt(n, t):
    return {
        'KZG_VerifyEval': 1, 'KZG_VerifyDeg': 1,
        'BLS_Verify': n, 'BLS_VerifyAgg': 1,
        'KZG_Commit': 1, 'KZG_ProveDeg': 1, 'KZG_Eval': n - 1,
        'BLS_Sign': 1, 'LagrangeInterp': 0, 'LagrangeEvalZero': 0,
    }

def ours_share_worst(n, t):
    return {
        'KZG_VerifyEval': 1 + t, 'KZG_VerifyDeg': 1,
        'BLS_Verify': n, 'BLS_VerifyAgg': 1,
        'KZG_Commit': 1, 'KZG_ProveDeg': 1, 'KZG_Eval': n - 1,
        'BLS_Sign': 1, 'LagrangeInterp': 0, 'LagrangeEvalZero': 0,
    }

# --- GKM22: Share ---
# GKM22 does not use BLS signatures.
def gkm22_share_opt(n, t):
    return {
        'KZG_VerifyEval': 2*n + t - 1, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 3, 'KZG_ProveDeg': 0, 'KZG_Eval': 2*n - 1,
        'BLS_Sign': 0, 'LagrangeInterp': 2, 'LagrangeEvalZero': 0,
    }

def gkm22_share_worst(n, t):
    return {
        'KZG_VerifyEval': 5*n*t - 4*t**2 + 4*n - 2, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 3, 'KZG_ProveDeg': 0,
        'KZG_Eval': 2*n - 1, 'BLS_Sign': 0,
        'LagrangeInterp': 2 + 2*n, 'LagrangeEvalZero': 0,
    }

# --- Ours: Handoff ---
# Each party acts as dealer for 2/a coupled sharings, verifying 2n ACKs each
# → 4n/a BLS_Verify (individual ACK verification).
# Each party acts as verifier for 2n/a coupled sharings, each with 2 agg sigs
# → 4n/a BLS_VerifyAgg (aggregated signature verification).
def ours_handoff_opt(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': 2*n/a + 1, 'KZG_VerifyDeg': 2*n/a,
        'BLS_Verify': 4*n/a, 'BLS_VerifyAgg': 4*n/a,
        'KZG_Commit': 2/a, 'KZG_ProveDeg': 2/a,
        'KZG_Eval': 2*n/a + 1, 'BLS_Sign': n/a,
        'LagrangeInterp': 2, 'LagrangeEvalZero': 0,
    }

def ours_handoff_worst(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (2*n + 2*n*t)/a + 1 + n, 'KZG_VerifyDeg': 2*n/a,
        'BLS_Verify': 4*n/a, 'BLS_VerifyAgg': 4*n/a,
        'KZG_Commit': 2/a, 'KZG_ProveDeg': 2/a,
        'KZG_Eval': 2*n/a + 1, 'BLS_Sign': n/a,
        'LagrangeInterp': 1, 'LagrangeEvalZero': 0,
    }

# --- GKM22: Handoff ---
# GKM22 does not use BLS signatures.
def gkm22_handoff_opt(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (2*n + 2*t + 2)/a + 1 + (t + 1),
        'KZG_VerifyDeg': 0, 'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 4/a, 'KZG_ProveDeg': 0,
        'KZG_Eval': 4*(n-1)/a + 1, 'BLS_Sign': 0,
        'LagrangeInterp': 4/a + 1, 'LagrangeEvalZero': 0,
    }

def gkm22_handoff_worst(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (10*n*t - 8*t**2 + 6*n)/a + 1 + n,
        'KZG_VerifyDeg': 0, 'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 4/a, 'KZG_ProveDeg': 0,
        'KZG_Eval': 4*(n-1)/a + 1, 'BLS_Sign': 0,
        'LagrangeInterp': (4*n + 4)/a + 1, 'LagrangeEvalZero': 0,
    }

# --- Reconstruct ---
def gkm22_recon_opt(n, t):
    return {
        'KZG_VerifyEval': t + 1, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 1,
    }

def gkm22_recon_worst(n, t):
    return {
        'KZG_VerifyEval': n, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 1,
    }

def ours_recon_opt(n, t):
    return {
        'KZG_VerifyEval': 0, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 2,
    }

def ours_recon_worst(n, t):
    return {
        'KZG_VerifyEval': n, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 1,
    }


# ================================================================
# Compute weighted cost
# ================================================================
def weighted_cost_s(op_counts, t):
    """Total weighted cost in seconds."""
    total = 0.0
    for op, cnt in op_counts.items():
        if cnt > 0:
            total += cnt * MICRO[op](t)
    return total / 1e6  # μs → s


# ================================================================
# Operation categories (matching paper notation)
# ================================================================
CATEGORIES = [
    {
        'name': r'$\mathsf{VerifyEval}$ / $\mathsf{VerifyDeg}$ / $\mathsf{Verify}$ / $\mathsf{VerifyAgg}$ (Pairing)',
        'ops': ['KZG_VerifyEval', 'KZG_VerifyDeg', 'BLS_Verify', 'BLS_VerifyAgg'],
        'color': '#B8C8D8',    # muted grey-blue — large area, unobtrusive
        'edge': '#8EA8C0',
    },
    {
        'name': r'$\mathsf{Commit}$ / $\mathsf{ProveDeg}$ / $\mathsf{Eval}$ (MSM)',
        'ops': ['KZG_Commit', 'KZG_ProveDeg', 'KZG_Eval'],
        'color': '#E8A0A0',    # soft coral — warm, clearly distinct from grey-blue
        'edge': '#C08080',
    },
    {
        'name': r'$\mathsf{Sign}$',
        'ops': ['BLS_Sign'],
        'color': '#FFD700',    # bright gold — high saturation, small area accent
        'edge': '#DAA520',
    },
    {
        'name': r'$\mathsf{Lagrange.Interp}$',
        'ops': ['LagrangeInterp'],
        'color': '#8070C0',    # deep lavender — high saturation, small area accent
        'edge': '#6050A0',
    },
    {
        'name': r'$\mathsf{Lagrange.EvalZero}$',
        'ops': ['LagrangeEvalZero'],
        'color': '#A8D8C8',    # mint green — cool tone, small area
        'edge': '#80B0A0',
    },
]


def category_breakdown_s(op_counts, t):
    """Compute weighted cost per category (seconds)."""
    result = []
    for cat in CATEGORIES:
        total = 0.0
        for op in cat['ops']:
            cnt = op_counts.get(op, 0)
            if cnt > 0:
                total += cnt * MICRO[op](t) / 1e6  # μs → s
        result.append(total)
    return result


# ================================================================
# Configuration
# ================================================================
N_VALUES = np.array([7, 15, 23, 31, 39, 47, 55, 63])
T_VALUES = (N_VALUES - 1) // 2

# Phase configurations
PHASE_CONFIGS = [
    {
        'title': r'(a) DPSS.Share',
        'funcs': [gkm22_share_opt, ours_share_opt,
                  gkm22_share_worst, ours_share_worst],
    },
    {
        'title': r'(b) DPSS.Handoff',
        'funcs': [gkm22_handoff_opt, ours_handoff_opt,
                  gkm22_handoff_worst, ours_handoff_worst],
    },
    {
        'title': r'(c) DPSS.Reconstruct',
        'funcs': [gkm22_recon_opt, ours_recon_opt,
                  gkm22_recon_worst, ours_recon_worst],
    },
]


# ================================================================
# Helper functions
# ================================================================
def _setup_log2_yaxis(ax, y_bot_exp, y_top_exp, step=2):
    """Configure log2 y-axis with 2^k ticks, matching fig1 style."""
    ticks = [2.0**k for k in range(y_bot_exp, y_top_exp + 1, step)]

    def _fmt(val, pos):
        if val <= 0:
            return ''
        exp = round(np.log2(val))
        if exp == 0:
            return '$1$'
        else:
            return '$2^{' + str(exp) + '}$'

    ax.set_yscale('log', base=2)
    ax.set_yticks(ticks)
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(_fmt))
    ax.yaxis.set_minor_locator(mticker.NullLocator())
    ax.grid(which='major', alpha=0.25, axis='y')
    ax.grid(which='major', alpha=0.0, axis='x')


def _add_ratio_annotation(ax, x_left, x_right, val_left, val_right,
                          anno_color, fontsize=8.0):
    """Add bracket + ratio annotation between two bars."""
    if val_left <= 0 or val_right <= 0:
        return
    ratio = val_left / val_right
    x_mid = (x_left + x_right) / 2.0
    taller = max(val_left, val_right)
    bracket_y = taller * 1.30
    tick_y = taller * 1.12

    ax.plot([x_left, x_right], [bracket_y, bracket_y],
            color=anno_color, linewidth=1.0, zorder=5, clip_on=False)
    ax.plot([x_left, x_left], [tick_y, bracket_y],
            color=anno_color, linewidth=1.0, zorder=5, clip_on=False)
    ax.plot([x_right, x_right], [tick_y, bracket_y],
            color=anno_color, linewidth=1.0, zorder=5, clip_on=False)

    if ratio >= 10:
        txt = '{:.0f}'.format(ratio) + r'$\times$'
    else:
        txt = '{:.1f}'.format(ratio) + r'$\times$'
    ax.text(x_mid, bracket_y * 1.20, txt,
            ha='center', va='bottom', fontsize=fontsize,
            color=anno_color, fontweight='bold',
            bbox=dict(boxstyle='round,pad=0.15', facecolor='white',
                      edgecolor='none', alpha=0.8),
            zorder=6, clip_on=False)


# ================================================================
# Figure 4: total weighted cost bar chart (4 solid-colour bars, no stacking)
# ================================================================

# Four bars per n, color-coded by (scheme, path):
BAR_STYLES = [
    {'label': r'GKM22 ($f=0$)', 'color': '#BDD0E0', 'edgecolor': '#7A9CB8', 'lw': 0.4, 'hatch': '///'},
    {'label': r'Ours ($f=0$)',  'color': '#B4D4C8', 'edgecolor': 'none',    'lw': 0,   'hatch': ''},
    {'label': r'GKM22 ($f=t$)', 'color': '#7A9CB8', 'edgecolor': '#4A6E8A', 'lw': 0.4, 'hatch': '///'},
    {'label': r'Ours ($f=t$)',  'color': '#5FA68C', 'edgecolor': 'none',    'lw': 0,   'hatch': ''},
]
RATIO_PAIRS = [
    (0, 1, '#3A6080'),
    (2, 3, '#1A5C44'),
]


def plot_fig4():
    """
    1×3 subplots: Share / Handoff / Reconstruct.
    Each n group has 4 solid-color bars (no stacking):
      [GKM22-Opt, Ours-Opt | small gap | GKM22-Worst, Ours-Worst]
    Ratio annotations show GKM22/Ours speedup between paired bars.
    """
    fig, axes = plt.subplots(1, 3, figsize=(17.4, 4.2))

    bar_width = 0.18
    inner_gap = 0.15
    offsets = [
        -(inner_gap / 2 + bar_width * 1.5),
        -(inner_gap / 2 + bar_width * 0.5),
        +(inner_gap / 2 + bar_width * 0.5),
        +(inner_gap / 2 + bar_width * 1.5),
    ]
    n_configs = len(N_VALUES)

    # Pre-compute totals for all phases and bar types
    phase_totals = []   # list of 4 lists, each length n_configs
    for phase in PHASE_CONFIGS:
        totals_per_bar = []
        for func in phase['funcs']:
            row = [weighted_cost_s(func(n, t), t)
                   for n, t in zip(N_VALUES, T_VALUES)]
            totals_per_bar.append(row)
        phase_totals.append(totals_per_bar)

    # Global y-range: unified across all 3 subplots
    y_bot_exp = -20
    y_top_exp = 6

    for ax_idx, (ax, phase) in enumerate(zip(axes, PHASE_CONFIGS)):
        x_base = np.arange(n_configs, dtype=float)
        totals_per_bar = phase_totals[ax_idx]

        # Draw bars
        for s_idx, style in enumerate(BAR_STYLES):
            x_pos = x_base + offsets[s_idx]
            vals = np.array(totals_per_bar[s_idx])
            # Replace zeros with a tiny positive for log scale
            vals_plot = np.where(vals > 0, vals, 1e-20)
            ax.bar(x_pos, vals_plot, bar_width * 0.90,
                   color=style['color'],
                   edgecolor=style['edgecolor'],
                   linewidth=style['lw'],
                   hatch=style['hatch'],
                   zorder=3)

        # Ratio annotations
        for num_idx, den_idx, anno_color in RATIO_PAIRS:
            for ci in range(n_configs):
                _add_ratio_annotation(
                    ax,
                    x_base[ci] + offsets[num_idx],
                    x_base[ci] + offsets[den_idx],
                    totals_per_bar[num_idx][ci],
                    totals_per_bar[den_idx][ci],
                    anno_color, fontsize=8.0)

        ax.set_xticks(x_base)
        ax.set_xticklabels([str(n) for n in N_VALUES])
        ax.set_xlim(x_base[0] - 0.6, x_base[-1] + 0.6)
        ax.set_title(phase['title'], fontsize=13, pad=5)
        ax.set_xlabel('Committee size $n$', fontsize=13)
        _setup_log2_yaxis(ax, y_bot_exp, y_top_exp, step=2)
        ax.set_ylim(2.0**y_bot_exp, 2.0**y_top_exp)

    axes[0].set_ylabel(r'Est.\ time (s)', fontsize=13)

    legend_handles = [
        mpatches.Patch(facecolor=s['color'], edgecolor=s['edgecolor'],
                       linewidth=0.8, hatch=s['hatch'], label=s['label'])
        for s in BAR_STYLES
    ]
    # Place legend inside the 3rd subplot (Reconstruct) at upper-left,
    # 2 rows: row1 = f=0 pair, row2 = f=t pair
    axes[2].legend(legend_handles, [s['label'] for s in BAR_STYLES],
                   loc='upper left', ncol=2,
                   fontsize=12, frameon=True, framealpha=0.92,
                   edgecolor='#cccccc', columnspacing=1.0,
                   handletextpad=0.4, handlelength=1.4,
                   borderaxespad=0.5)
    fig.tight_layout()
    save_fig(fig, 'fig4_weighted_cost_comparison')
    plt.close(fig)


# ================================================================
# Data table (console output)
# ================================================================
def print_data_table():
    print("\n" + "=" * 100)
    print("Weighted cost of key cryptographic operations (s, per party per secret)")
    print("=" * 100)

    print("\n{:>4s} {:>3s} | {:^28s} | {:^28s} | {:^28s}".format(
        'n', 't', '--- Share ---', '--- Handoff ---', '--- Recon ---'))
    print("{:>4s} {:>3s} | {:>6s} {:>6s} {:>6s} {:>6s} | {:>6s} {:>6s} {:>6s} {:>6s} | {:>6s} {:>6s} {:>6s} {:>6s}".format(
        '', '', 'G-Opt', 'G-Wst', 'O-Opt', 'O-Wst',
        'G-Opt', 'G-Wst', 'O-Opt', 'O-Wst',
        'G-Opt', 'G-Wst', 'O-Opt', 'O-Wst'))
    print("-" * 100)

    for n, t in zip(N_VALUES, T_VALUES):
        vals = []
        for func in [gkm22_share_opt, gkm22_share_worst,
                      ours_share_opt, ours_share_worst,
                      gkm22_handoff_opt, gkm22_handoff_worst,
                      ours_handoff_opt, ours_handoff_worst,
                      gkm22_recon_opt, gkm22_recon_worst,
                      ours_recon_opt, ours_recon_worst]:
            vals.append(weighted_cost_s(func(n, t), t))

        print("{:>4d} {:>3d} | {:>6.4f} {:>6.3f} {:>6.4f} {:>6.4f} | {:>6.4f} {:>6.4f} {:>6.4f} {:>6.4f} | {:>6.5f} {:>6.4f} {:>8.6f} {:>6.4f}".format(
            n, t, *vals))

    print("\n" + "=" * 60)
    print("Ratio (GKM22 / Ours)")
    print("=" * 60)
    print("{:>4s} {:>3s} | {:>10s} {:>10s} | {:>10s} {:>10s} | {:>10s} {:>10s}".format(
        'n', 't', 'Sh-Opt', 'Sh-Wrst', 'HO-Opt', 'HO-Wrst', 'Rc-Opt', 'Rc-Wrst'))
    print("-" * 80)

    for n, t in zip(N_VALUES, T_VALUES):
        s_g = weighted_cost_s(gkm22_share_opt(n, t), t)
        s_o = weighted_cost_s(ours_share_opt(n, t), t)
        sw_g = weighted_cost_s(gkm22_share_worst(n, t), t)
        sw_o = weighted_cost_s(ours_share_worst(n, t), t)
        h_g = weighted_cost_s(gkm22_handoff_opt(n, t), t)
        h_o = weighted_cost_s(ours_handoff_opt(n, t), t)
        hw_g = weighted_cost_s(gkm22_handoff_worst(n, t), t)
        hw_o = weighted_cost_s(ours_handoff_worst(n, t), t)
        r_g = weighted_cost_s(gkm22_recon_opt(n, t), t)
        r_o = weighted_cost_s(ours_recon_opt(n, t), t)
        rw_g = weighted_cost_s(gkm22_recon_worst(n, t), t)
        rw_o = weighted_cost_s(ours_recon_worst(n, t), t)

        sr = s_g/s_o if s_o > 0 else float('inf')
        swr = sw_g/sw_o if sw_o > 0 else float('inf')
        hr = h_g/h_o if h_o > 0 else float('inf')
        hwr = hw_g/hw_o if hw_o > 0 else float('inf')
        rr = r_g/r_o if r_o > 0 else float('inf')
        rwr = rw_g/rw_o if rw_o > 0 else float('inf')

        print("{:>4d} {:>3d} | {:>9.2f}x {:>9.2f}x | {:>9.2f}x {:>9.2f}x | {:>9.2f}x {:>9.2f}x".format(
            n, t, sr, swr, hr, hwr, rr, rwr))


# ================================================================
# Main
# ================================================================
def main():
    ensure_dirs()

    print("=" * 60)
    print("DPSS — Weighted Crypto Op Cost Comparison (Figure 4)")
    print("  4 operation categories, stacked bars")
    print("=" * 60)

    print("\n[Fig4] Generating stacked bar chart...")
    plot_fig4()

    print_data_table()

    print("\n" + "=" * 60)
    print("Done! Figure saved to " + os.path.abspath(FIGURES_DIR))
    print("  - fig4_weighted_cost_comparison.pdf")
    print("=" * 60)


if __name__ == '__main__':
    main()
