#!/usr/bin/env python3
"""
Estimated computation cost of our scheme and of FaB-DPSS (Figure 4).

For each of DPSS.Share, DPSS.Handoff and DPSS.Reconstruct, the number of
cryptographic operations of one party per secret is multiplied by the
measured time of each operation (evaluation/results/micro.csv). Both schemes
are counted in the best case (f = 0) and in the worst case (f = t), for
n in {7, 15, ..., 63} and t = (n-1)/2.

Usage:
    python3 evaluation/plot_op_cost_comparison.py

Output: evaluation/figures/fig4_weighted_cost_comparison.pdf and a table of
the plotted values on standard output.
"""

import csv
import os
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

# Input and output directories, next to this script
_HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(_HERE, 'results')
FIGURES_DIR = os.path.join(_HERE, 'figures')


def ensure_dirs():
    os.makedirs(FIGURES_DIR, exist_ok=True)


def save_fig(fig, basename):
    path = os.path.join(FIGURES_DIR, basename + '.pdf')
    fig.savefig(path)
    print('  -> Saved ' + path)


# ================================================================
# Measured time of every operation (microseconds)
# ================================================================
def _load_micro_csv():
    """Read micro.csv and return a dict: operation -> function of t.

    The parameter column is '-' for an operation of constant cost, 't=..'
    for the KZG operations, 'k=..' for the number of keys of BLS_VerifyAgg
    and 'n=..' for the number of points of the Lagrange operations.
    """
    path = os.path.join(RESULTS_DIR, 'micro.csv')
    if not os.path.exists(path):
        raise SystemExit(path + ' not found, run bench_micro first')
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

    # KZG operations measured per threshold t
    for op in ['KZG_Commit', 'KZG_ProveDeg', 'KZG_Eval']:
        table = {}
        for key, val in raw[op].items():
            if key.startswith('t='):
                table[int(key[2:])] = val
        micro[op] = (lambda tbl: lambda t: tbl[t])(table)

    # Operations of constant cost
    for op in ['KZG_VerifyEval', 'KZG_VerifyDeg']:
        micro[op] = (lambda v: lambda t: v)(raw[op]['-'])

    micro['BLS_Sign'] = (lambda v: lambda t: v)(raw['BLS_Sign']['-'])
    micro['BLS_Verify'] = (lambda v: lambda t: v)(raw['BLS_Verify']['-'])

    # BLS_VerifyAgg is dominated by its pairing check and hardly depends on
    # the number of keys, so the mean of the measured values is used.
    agg_vals = list(raw['BLS_VerifyAgg'].values())
    avg_agg = sum(agg_vals) / len(agg_vals)
    micro['BLS_VerifyAgg'] = (lambda v: lambda t: v)(avg_agg)

    # Lagrange operations measured per number of points
    for op in ['LagrangeInterp', 'LagrangeEvalZero']:
        table = {}
        for key, val in raw[op].items():
            if key.startswith('n='):
                table[int(key[2:])] = val
        # Interpolation uses t+1 points
        micro[op] = (lambda tbl: lambda t: tbl[t + 1])(table)

    return micro


MICRO = _load_micro_csv()


# ================================================================
# Operation counts of one party per secret
# ================================================================

# --- Ours: Share ---
# The dealer verifies n acknowledgement signatures (BLS_Verify) and a party
# verifies one aggregate signature (BLS_VerifyAgg).
def ours_share_best(n, t):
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

# --- FaB-DPSS: Share (no BLS signatures) ---
def fab_share_best(n, t):
    return {
        'KZG_VerifyEval': 2*n + t - 1, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 3, 'KZG_ProveDeg': 0, 'KZG_Eval': 2*n - 1,
        'BLS_Sign': 0, 'LagrangeInterp': 2, 'LagrangeEvalZero': 0,
    }

def fab_share_worst(n, t):
    return {
        'KZG_VerifyEval': 5*n*t - 4*t**2 + 4*n - 2, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 3, 'KZG_ProveDeg': 0,
        'KZG_Eval': 2*n - 1, 'BLS_Sign': 0,
        'LagrangeInterp': 2 + 2*n, 'LagrangeEvalZero': 0,
    }

# --- Ours: Handoff ---
# Per-party per-secret account (n' = n, t' = t, one batch of a = n - t
# secrets). The count sums the work of one dealer, one receiving party in a
# single committee role and the Refresh constructor, each divided by a where
# the work is paid once per batch:
#   dealer (one coupled sharing = two polynomials): 2 Commit, 2 ProveDeg,
#     2n+1 Eval (n old shares, n new shares, the coupling witness W_0),
#     2n BLS_Verify (n ACKs from P, n ACKs from P');
#   receiver (one role): per dealer 2 VerifyDeg, 1 coupling VerifyEval,
#     1 share VerifyEval, 1 BLS_Sign, and on the certificate 2 BLS_VerifyAgg
#     (one aggregate per committee), i.e. 2n/a VerifyDeg, 2n/a VerifyEval,
#     n/a BLS_Sign, 2n/a BLS_VerifyAgg; worst case adds the opened shares
#     of up to 2t absent signers per dealer, 2nt/a VerifyEval;
#   refresh: the constructor interpolates one candidate (LagrangeInterp)
#     and opens the refreshed commitment at 0 (1 Eval), every party checks
#     that opening (1 VerifyEval); worst case verifies every share (n).
# A party holding both roles would add n/a share checks and n/a signatures;
# this is omitted here and FaB-DPSS is counted under the same single-role
# convention.
def ours_handoff_best(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': 2*n/a + 1, 'KZG_VerifyDeg': 2*n/a,
        'BLS_Verify': 2*n/a, 'BLS_VerifyAgg': 2*n/a,
        'KZG_Commit': 2/a, 'KZG_ProveDeg': 2/a,
        'KZG_Eval': (2*n + 1)/a + 1, 'BLS_Sign': n/a,
        # One candidate is interpolated and the remaining shares are checked
        # against it (field operations only, counted in the interpolation).
        'LagrangeInterp': 1, 'LagrangeEvalZero': 0,
    }

def ours_handoff_worst(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (2*n + 2*n*t)/a + 1 + n, 'KZG_VerifyDeg': 2*n/a,
        'BLS_Verify': 2*n/a, 'BLS_VerifyAgg': 2*n/a,
        # With 2t+1 or more shares the commitment comparison is skipped, so
        # only the candidate interpolation precedes the per-share checks.
        'KZG_Commit': 2/a, 'KZG_ProveDeg': 2/a,
        'KZG_Eval': (2*n + 1)/a + 1, 'BLS_Sign': n/a,
        'LagrangeInterp': 2, 'LagrangeEvalZero': 0,
    }

# --- FaB-DPSS: Handoff ---
def fab_handoff_best(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (2*n + 2*t + 2)/a + 1 + (t + 1),
        'KZG_VerifyDeg': 0, 'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 4/a, 'KZG_ProveDeg': 0,
        'KZG_Eval': 4*(n-1)/a + 1, 'BLS_Sign': 0,
        'LagrangeInterp': 4/a + 1, 'LagrangeEvalZero': 0,
    }

def fab_handoff_worst(n, t):
    a = float(n - t)
    return {
        'KZG_VerifyEval': (10*n*t - 8*t**2 + 6*n)/a + 1 + n,
        'KZG_VerifyDeg': 0, 'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 4/a, 'KZG_ProveDeg': 0,
        'KZG_Eval': 4*(n-1)/a + 1, 'BLS_Sign': 0,
        'LagrangeInterp': (4*n + 4)/a + 1, 'LagrangeEvalZero': 0,
    }

# --- Reconstruct ---
def fab_recon_best(n, t):
    return {
        'KZG_VerifyEval': t + 1, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 1,
    }

def fab_recon_worst(n, t):
    return {
        'KZG_VerifyEval': n, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 0, 'LagrangeEvalZero': 1,
    }

def ours_recon_best(n, t):
    # The candidate polynomial is interpolated in full: it is evaluated at
    # every remaining index or committed to.
    return {
        'KZG_VerifyEval': 0, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 1, 'LagrangeEvalZero': 0,
    }

def ours_recon_worst(n, t):
    # With 2t'+1 or more shares the commitment comparison is skipped, so
    # only the candidate interpolation precedes the per-share checks.
    return {
        'KZG_VerifyEval': n, 'KZG_VerifyDeg': 0,
        'BLS_Verify': 0, 'BLS_VerifyAgg': 0,
        'KZG_Commit': 0, 'KZG_ProveDeg': 0, 'KZG_Eval': 0,
        'BLS_Sign': 0, 'LagrangeInterp': 1, 'LagrangeEvalZero': 1,
    }


# ================================================================
# Estimated cost
# ================================================================
def weighted_cost_s(op_counts, t):
    """Sum of count times measured time, in seconds."""
    total = 0.0
    for op, cnt in op_counts.items():
        if cnt > 0:
            total += cnt * MICRO[op](t)
    return total / 1e6  # us -> s


# ================================================================
# Configuration
# ================================================================
N_VALUES = np.array([7, 15, 23, 31, 39, 47, 55, 63])
T_VALUES = (N_VALUES - 1) // 2

# Bar order of every panel: FaB-DPSS and ours for f = 0, then for f = t
PHASE_CONFIGS = [
    {
        'title': r'(a) DPSS.Share',
        'funcs': [fab_share_best, ours_share_best,
                  fab_share_worst, ours_share_worst],
    },
    {
        'title': r'(b) DPSS.Handoff',
        'funcs': [fab_handoff_best, ours_handoff_best,
                  fab_handoff_worst, ours_handoff_worst],
    },
    {
        'title': r'(c) DPSS.Reconstruct',
        'funcs': [fab_recon_best, ours_recon_best,
                  fab_recon_worst, ours_recon_worst],
    },
]


# ================================================================
# Helper functions
# ================================================================
def _setup_log2_yaxis(ax, y_bot_exp, y_top_exp, step=2):
    """Log2 y-axis with ticks 2^k for k in range(y_bot_exp, y_top_exp+1, step)."""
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
    """Bracket over two bars, labelled with the ratio left / right."""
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
# Figure 4
# ================================================================

# Four bars per committee size
BAR_STYLES = [
    {'label': r'FaB-DPSS ($f=0$)', 'color': '#BDD0E0', 'edgecolor': '#7A9CB8', 'lw': 0.4, 'hatch': '///'},
    {'label': r'Ours ($f=0$)',  'color': '#B4D4C8', 'edgecolor': 'none',    'lw': 0,   'hatch': ''},
    {'label': r'FaB-DPSS ($f=t$)', 'color': '#7A9CB8', 'edgecolor': '#4A6E8A', 'lw': 0.4, 'hatch': '///'},
    {'label': r'Ours ($f=t$)',  'color': '#5FA68C', 'edgecolor': 'none',    'lw': 0,   'hatch': ''},
]
# Pairs of bars annotated with their ratio, and the annotation colour
RATIO_PAIRS = [
    (0, 1, '#3A6080'),
    (2, 3, '#1A5C44'),
]


def plot_fig4():
    """Three panels (Share, Handoff, Reconstruct), four bars per n."""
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

    # Estimated cost of every bar
    phase_totals = []
    for phase in PHASE_CONFIGS:
        totals_per_bar = []
        for func in phase['funcs']:
            row = [weighted_cost_s(func(n, t), t)
                   for n, t in zip(N_VALUES, T_VALUES)]
            totals_per_bar.append(row)
        phase_totals.append(totals_per_bar)

    # Common y-range of the three panels
    y_bot_exp = -20
    y_top_exp = 6

    for ax_idx, (ax, phase) in enumerate(zip(axes, PHASE_CONFIGS)):
        x_base = np.arange(n_configs, dtype=float)
        totals_per_bar = phase_totals[ax_idx]

        for s_idx, style in enumerate(BAR_STYLES):
            x_pos = x_base + offsets[s_idx]
            vals = np.array(totals_per_bar[s_idx])
            # A zero cannot be drawn on a log scale
            vals_plot = np.where(vals > 0, vals, 1e-20)
            ax.bar(x_pos, vals_plot, bar_width * 0.90,
                   color=style['color'],
                   edgecolor=style['edgecolor'],
                   linewidth=style['lw'],
                   hatch=style['hatch'],
                   zorder=3)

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
# Table of the plotted values
# ================================================================
def print_data_table():
    print("Estimated cost in seconds, one party per secret"
          " (F = FaB-DPSS, O = ours)")
    print("{:>4s} {:>3s} | {:^28s} | {:^28s} | {:^28s}".format(
        'n', 't', 'Share', 'Handoff', 'Reconstruct'))
    print("{:>4s} {:>3s} | {:>6s} {:>6s} {:>6s} {:>6s} | {:>6s} {:>6s} {:>6s} {:>6s} | {:>6s} {:>6s} {:>6s} {:>6s}".format(
        '', '', *(['F f=0', 'F f=t', 'O f=0', 'O f=t'] * 3)))
    print("-" * 100)

    for n, t in zip(N_VALUES, T_VALUES):
        vals = []
        for func in [fab_share_best, fab_share_worst,
                      ours_share_best, ours_share_worst,
                      fab_handoff_best, fab_handoff_worst,
                      ours_handoff_best, ours_handoff_worst,
                      fab_recon_best, fab_recon_worst,
                      ours_recon_best, ours_recon_worst]:
            vals.append(weighted_cost_s(func(n, t), t))

        print("{:>4d} {:>3d} | {:>6.4f} {:>6.3f} {:>6.4f} {:>6.4f} | {:>6.4f} {:>6.4f} {:>6.4f} {:>6.4f} | {:>6.5f} {:>6.4f} {:>8.6f} {:>6.4f}".format(
            n, t, *vals))

    print("\nRatio FaB-DPSS / ours")
    print("{:>4s} {:>3s} | {:>10s} {:>10s} | {:>10s} {:>10s} | {:>10s} {:>10s}".format(
        'n', 't', 'Share f=0', 'Share f=t', 'Hand. f=0', 'Hand. f=t',
        'Rec. f=0', 'Rec. f=t'))
    print("-" * 80)

    pairs = [(fab_share_best, ours_share_best),
             (fab_share_worst, ours_share_worst),
             (fab_handoff_best, ours_handoff_best),
             (fab_handoff_worst, ours_handoff_worst),
             (fab_recon_best, ours_recon_best),
             (fab_recon_worst, ours_recon_worst)]
    for n, t in zip(N_VALUES, T_VALUES):
        ratios = [weighted_cost_s(fab(n, t), t) / weighted_cost_s(ours(n, t), t)
                  for fab, ours in pairs]
        print("{:>4d} {:>3d} | {:>9.2f}x {:>9.2f}x | {:>9.2f}x {:>9.2f}x | {:>9.2f}x {:>9.2f}x".format(
            n, t, *ratios))


def main():
    ensure_dirs()
    plot_fig4()
    print_data_table()


if __name__ == '__main__':
    main()
